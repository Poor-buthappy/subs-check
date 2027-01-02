if True:
          import yaml, json, base64, urllib.parse, urllib.request, os, re
          import concurrent.futures

          # ================= 1. 提取并清洗节点至 All.txt =================
          if os.path.exists("output/all.yaml"):
              with open("output/all.yaml", "r", encoding="utf-8", errors="ignore") as f:
                  raw_text = f.read()
              # 擦除乱码控制符（如 #x009f），防止 PyYAML 报错崩溃，100% 保留中文和 Emoji
              clean_text = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', '', raw_text)
              data = yaml.safe_load(clean_text) or {}
              proxies = data.get("proxies", [])
              lines = []

              def is_invalid(val):
                  s = str(val).strip().lower()
                  return not s or s in ("none", "null", "undefined", "0") or "undefined" in s

              for p in proxies:
                  if not isinstance(p, dict):
                      continue
                  t = str(p.get("type", "")).lower()
                  raw_name = str(p.get("name", "node"))
                  server = str(p.get("server", "")).strip()
                  port = str(p.get("port", "")).strip()

                  if is_invalid(server) or is_invalid(port) or "undefined" in raw_name.lower():
                      continue
                  if server in ("127.0.0.1", "0.0.0.0", "localhost"):
                      continue

                  name = urllib.parse.quote(raw_name)

                  if t == "vless":
                      uuid = str(p.get("uuid", "")).strip()
                      if is_invalid(uuid): continue
                      net = p.get("network", "tcp")
                      tls = "tls" if p.get("tls") else "none"
                      if p.get("reality-opts"):
                          tls = "reality"
                      q = {"type": net, "security": tls}
                      if p.get("servername"):
                          q["sni"] = p["servername"]
                      if net == "ws":
                          ws = p.get("ws-opts", {})
                          if ws.get("path"): q["path"] = ws["path"]
                          if ws.get("headers", {}).get("Host"): q["host"] = ws["headers"]["Host"]
                      elif net == "grpc":
                          grpc = p.get("grpc-opts", {})
                          if grpc.get("grpc-service-name"): q["serviceName"] = grpc["grpc-service-name"]
                      if tls == "reality":
                          ro = p.get("reality-opts", {})
                          if ro.get("public-key"): q["pbk"] = ro["public-key"]
                          if ro.get("short-id"): q["sid"] = ro["short-id"]
                      if p.get("client-fingerprint"):
                          q["fp"] = p["client-fingerprint"]
                      if p.get("flow"):
                          q["flow"] = p["flow"]
                      query = urllib.parse.urlencode(q)
                      lines.append(f"vless://{uuid}@{server}:{port}?{query}#{name}")

                  elif t == "vmess":
                      uuid = str(p.get("uuid", "")).strip()
                      if is_invalid(uuid): continue
                      net = p.get("network", "tcp")
                      ws = p.get("ws-opts", {})
                      vmess_obj = {
                          "v": "2",
                          "ps": raw_name,
                          "add": server,
                          "port": port,
                          "id": uuid,
                          "aid": str(p.get("alterId", 0)),
                          "scy": str(p.get("cipher", "auto")),
                          "net": net,
                          "type": "none",
                          "host": ws.get("headers", {}).get("Host", ""),
                          "path": ws.get("path", ""),
                          "tls": "tls" if p.get("tls") else "",
                          "sni": p.get("servername", "")
                      }
                      b64 = base64.b64encode(json.dumps(vmess_obj, ensure_ascii=False).encode("utf-8")).decode("utf-8")
                      lines.append(f"vmess://{b64}")

                  elif t == "trojan":
                      raw_pwd = str(p.get("password", "")).strip()
                      if is_invalid(raw_pwd): continue
                      pwd = urllib.parse.quote(raw_pwd)
                      net = p.get("network", "tcp")
                      q = {"type": net, "security": "tls"}
                      if p.get("sni"): q["sni"] = p["sni"]
                      if net == "ws":
                          ws = p.get("ws-opts", {})
                          if ws.get("path"): q["path"] = ws["path"]
                          if ws.get("headers", {}).get("Host"): q["host"] = ws["headers"]["Host"]
                      query = urllib.parse.urlencode(q)
                      lines.append(f"trojan://{pwd}@{server}:{port}?{query}#{name}")

                  elif t == "hysteria2":
                      raw_pwd = str(p.get("password", "")).strip()
                      if is_invalid(raw_pwd): continue
                      pwd = urllib.parse.quote(raw_pwd)
                      q = {}
                      if p.get("sni"): q["sni"] = p["sni"]
                      if p.get("obfs"):
                          q["obfs"] = p["obfs"]
                          if p.get("obfs-password"): q["obfs-password"] = p["obfs-password"]
                      if p.get("skip-cert-verify"): q["insecure"] = "1"
                      query = urllib.parse.urlencode(q)
                      q_str = f"?{query}" if query else ""
                      lines.append(f"hysteria2://{pwd}@{server}:{port}{q_str}#{name}")

              lines = sorted(list(set(lines)), key=lambda x: x.split("://")[0])
              with open("All.txt", "w", encoding="utf-8") as f:
                  f.write("\n".join(lines) + ("\n" if lines else ""))
              print(f"✅ 成功提取并生成 {len(lines)} 个有效节点到 All.txt")

                   # ================= 2. 远程淘金 + 5层自动化清洗并永久覆写 config/config.yaml =================
          # ⬅️ 流程目的：后台读取休眠的远程大清单挖出新源，与本地现有源一起经过“日志死链剔除 -> 同源归一化 ->
          # ⬅️           多格式与拆分包合并 -> 20线程并发探活”5层严选，只把100%存活的精华源永久写回 config.yaml。
          cfg_path = "config/config.yaml"
          if not os.path.exists(cfg_path):
              exit(0)
          with open(cfg_path, "r", encoding="utf-8") as f:
              cfg_lines = f.readlines()
          sub_start = -1
          remote_harvest_urls = []
          for idx, line in enumerate(cfg_lines):
              s = line.strip()
              # ⬅️ 暗号识别：读取带 "# remote-harvest:" 的休眠远程大清单，交由后台静默淘金
              if s.startswith("# remote-harvest:"):
                  r_url = s.split(":", 1)[1].strip().strip('"').strip("'")
                  if r_url.startswith("http"):
                      remote_harvest_urls.append(r_url)
              if s.startswith("sub-urls:"):
                  sub_start = idx
                  break
          if sub_start == -1:
              exit(0)
          header_lines = cfg_lines[:sub_start + 1]
          raw_urls = []
          for line in cfg_lines[sub_start + 1:]:
              s = line.strip()
              if not s or s.startswith("#"):
                  if s.startswith("# - "):
                      header_lines.append(line)
                  continue
              if s.startswith("- "):
                  url_val = s[2:].strip().strip('"').strip("'")
                  if url_val:
                      raw_urls.append(url_val)
          local_count = len(raw_urls)
          # ⬅️ 第1步（后台淘金）：拉取休眠远程大清单，提取潜在新源加入候选池（绝不直接给主程序测速）
          harvested_raw = []
          for r_url in remote_harvest_urls:
              try:
                  req = urllib.request.Request(r_url, headers={"User-Agent": "Mozilla/5.0"})
                  with urllib.request.urlopen(req, timeout=10) as resp:
                      if resp.status == 200:
                          r_text = resp.read().decode("utf-8", errors="ignore")
                          for m in re.finditer(r'https?://[^\s"\'<>]+', r_text):
                              cand = m.group(0).rstrip('":,;')
                              if cand != r_url:
                                  harvested_raw.append(cand)
              except Exception as e:
                  print(f"⚠️ 拉取远程淘金清单失败 ({r_url}): {e}")
          # ⬅️ 第2步（日志取证）：从本次真实运行日志中全覆盖抓取报错源（含 404/403无权限/未知格式/空列表/超时）
          bad_urls_from_log = set()
          if os.path.exists("run.log"):
              with open("run.log", "r", encoding="utf-8", errors="ignore") as lf:
                  log_content = re.sub(r'\x1b\[[0-9;]*m', '', lf.read())
              for m in re.finditer(r'(?:订阅失效|获取失败|解析失败|未知格式|空列表|无权限访问)[^\n]*?(https?://[^\s"\'<>]+)', log_content):
                  bad_urls_from_log.add(m.group(1).rstrip('":,;)'))
              for m in re.finditer(r'(?:Get|Head)\s+"?(https?://[^\s"\'<>]+)"?:\s*(?:context deadline exceeded|dial tcp|EOF|no such host|connection refused)', log_content):
                  bad_urls_from_log.add(m.group(1).rstrip('":,;)'))
          deleted_groups = {}
          def add_deleted(reason, url):
              deleted_groups.setdefault(reason, []).append(url)
          def normalize_github(u):
              u_clean = u.split("#")[0].strip()
              u_clean = re.sub(r'^https?://(gh-proxy\.com|ghfast\.top|mirror\.ghproxy\.com)/+', '', u_clean)
              if not u_clean.startswith("http"):
                  u_clean = "https://" + u_clean
              m_cdn = re.match(r'^https?://cdn\.jsdelivr\.net/gh/([^/]+)/([^@]+)@([^/]+)/(.+)$', u_clean)
              if m_cdn:
                  return f"{m_cdn.group(1)}/{m_cdn.group(2)}/{m_cdn.group(3)}/{m_cdn.group(4)}".lower(), f"{m_cdn.group(1)}/{m_cdn.group(2)}".lower()
              m_raw = re.match(r'^https?://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$', u_clean)
              if m_raw:
                  return f"{m_raw.group(1)}/{m_raw.group(2)}/{m_raw.group(3)}/{m_raw.group(4)}".lower(), f"{m_raw.group(1)}/{m_raw.group(2)}".lower()
              m_gh = re.match(r'^https?://github\.com/([^/]+)/([^/]+)/raw/(?:refs/heads/)?([^/]+)/(.+)$', u_clean)
              if m_gh:
                  return f"{m_gh.group(1)}/{m_gh.group(2)}/{m_gh.group(3)}/{m_gh.group(4)}".lower(), f"{m_gh.group(1)}/{m_gh.group(2)}".lower()
              return u_clean.lower(), ""
          def url_priority(u):
              score = 0
              u_low = u.lower()
              # 1. 来源渠道优先级（越直连、越少中间商分数越低，优先保留）
              if "https://raw.githubusercontent.com" in u_low:
                  score -= 20  # GitHub 官方直链，无缓存延迟，最优先
              elif "https://github.com" in u_low and "/raw/" in u_low:
                  score -= 15  # GitHub 跳转直链，次优先
              elif ".github.io/" in u_low:
                  score -= 12  # GitHub Pages 静态托管
              elif not any(k in u_low for k in ("jsdelivr", "gh-proxy", "ghfast", "ghproxy", "statically", "gitmirror")):
                  score -= 10  # 作者自建独立服务器、Workers 或独立域名源站
              else:
                  score += 15  # 第三方 CDN 或反代镜像（有缓存延迟，仅在无源站时保留）
              # 2. 格式优先级（明文体积小、解析快，优先于 Base64 和厚重的 Clash YAML）
              if not any(k in u_low for k in ("base64", ".b64", "clash", ".yaml", ".yml")):
                  score -= 5
              # 3. 路径简洁度（不带 refs/heads/ 冗长前缀的优先）
              if "/refs/heads/" not in u_low:
                  score -= 2
              # 4. 保留带作者/频道备注（#备注）的链接，方便日后溯源
              if "#" in u_low:
                  score -= 1
              return score
          # ⬅️ 第3步（精准斩首 & 同源去重）：剔除日志实锤报错源、过期历史快照，跨域名/CDN归一化保留直连源站
          local_set = set(raw_urls)
          all_candidates = list(dict.fromkeys(raw_urls + harvested_raw))
          sorted_urls = sorted(all_candidates, key=url_priority)
          seen_canon = set()
          step1_urls = []
          repo_files = {}
          for u in sorted_urls:
              is_new = u not in local_set
              pure_u = u.split("#")[0].strip()
              if pure_u in bad_urls_from_log:
                  if not is_new: add_deleted("测速日志实锤失效(404/403/未知格式)", u)
                  continue
              if re.search(r'/snapshots/|/\d{8}T\d{6}Z', u):
                  if not is_new: add_deleted("过期历史快照", u)
                  continue
              canon, repo = normalize_github(u)
              if canon in seen_canon:
                  if not is_new: add_deleted("同源路径/镜像重复", u)
                  continue
              seen_canon.add(canon)
              step1_urls.append((u, canon, repo, is_new))
              if repo:
                  repo_files.setdefault(repo, []).append(canon)
          repos_with_master = set()
          for repo, files in repo_files.items():
              if len(files) >= 4:
                  for f in files:
                      fname = f.split("/")[-1]
                      if re.match(r'^(all|mix|mixed|super|all_sub|all_configs|all_sources|all_valid_proxies|v2ray)(\.|_|$)', fname):
                          repos_with_master.add(repo)
                          break
          # ⬅️ 第4步（同仓库精简）：合并同仓库 Base64/Clash 多格式副本，已含全量总表时自动吸收拆分小包
          step2_urls = []
          seen_stem = set()
          for u, canon, repo, is_new in step1_urls:
              fname = canon.split("/")[-1]
              if repo in repos_with_master:
                  is_master = bool(re.match(r'^(all|mix|mixed|super|all_sub|all_configs|all_sources|all_valid_proxies|v2ray)(\.|_|$)', fname))
                  is_split = bool(re.search(r'/(country|countries|regions|port|by_protocol|by-country|categories|category|split|configs/[a-z]{2}/|port_\d+)', canon))
                  if not is_master and is_split:
                      if not is_new: add_deleted("已含全量总表，吸收拆分包", u)
                      continue
              stem = re.sub(r'(_base64|-base64|\.b64|_plain|-plain|\.meta\.yml|\.yaml|\.yml|\.txt)$', '', canon)
              stem = stem.replace('/base64/', '/').replace('/normal/', '/')
              if repo and stem in seen_stem:
                  if not is_new: add_deleted("同仓库多格式副本重复", u)
                  continue
              seen_stem.add(stem)
              step2_urls.append((u, is_new))
          # ⬅️ 第5步（20线程并发探活 + 通用套娃剥壳淘金）：验证直接节点源；若遇到任何配置模板/嵌套壳子，榨取其内部真实订阅网址（绝不提明文单节点与规则集）后丢弃壳子本身
          def extract_nested_subs(text):
              subs = []
              # 只提取 http/https 订阅链接，天然免疫 vless:// vmess:// 等单条明文节点
              for m in re.finditer(r'(?:url["\']?\s*[:=]\s*["\']?|^\s*-\s*["\']?)(https?://[^\s"\'<>#]+)', text, re.M):
                  s_url = m.group(1).strip().rstrip('",;\')')
                  low = s_url.lower()
                  # 过滤规则集、地理库、二进制、网页主页及失效转换接口
                  if any(k in low for k in ("sub.xeton.dev", "acl4ssr", "ruleset", "geosite", "geoip", ".mrs", ".list", ".png", ".jpg", ".svg", "t.me/", "youtube.com", "youtu.be")):
                      continue
                  if re.match(r'^https?://github\.com/[^/]+/[^/]+/?$', low):
                      continue
                  subs.append(s_url)
              return list(dict.fromkeys(subs))

          def check_url_alive(item):
              u, is_new = item
              target = u.split("#")[0].strip()
              try:
                  req = urllib.request.Request(target, headers={"User-Agent": "Mozilla/5.0"})
                  with urllib.request.urlopen(req, timeout=8) as resp:
                      if resp.status != 200:
                          return (u, is_new, False, "HTTP访问失败/404死链", [])
                      body = resp.read(65536).decode("utf-8", errors="ignore")
                      b_low = body.lower()
                      if not body.strip() or ("<html" in b_low and "\nproxies:" not in b_low):
                          return (u, is_new, False, "内容为空/无效空壳源", [])
                      # ⬅️ 识别任何客户端配置模板（Mihomo/Clash/Sing-box）：榨取内部真实订阅网址后淘汰模板本身
                      is_template = (("proxy-groups:" in b_low or "rule-providers:" in b_low) and not re.search(r'(?m)^proxies:\s*$', b_low)) or ('"outbounds"' in b_low and '"route"' in b_low)
                      if is_template:
                          return (u, is_new, False, "客户端配置模板(已榨取内部订阅)", extract_nested_subs(body))
                      has_proto = any(k in b_low for k in ("vless://", "vmess://", "trojan://", "hysteria2://", "ss://", "proxies:"))
                      if not has_proto:
              # ⬅️ 整段4字节边界对齐解码 Base64（兼容标准与 URL-Safe 变体，防止大体积 Base64 节点包被截断误删）
              try:
                  b64_clean = re.sub(r'\s+', '', body.lstrip('\ufeff'))[:65536]
                  b64_clean = b64_clean[:len(b64_clean) - (len(b64_clean) % 4)]
                  if len(b64_clean) >= 16:
                      decoded = base64.urlsafe_b64decode(b64_clean).decode("utf-8", errors="ignore").lower()
                      has_proto = any(k in decoded for k in ("vless://", "vmess://", "trojan://", "hysteria2://", "ss://"))
              except Exception:
                  pass
                      if not has_proto:
                          # ⬅️ 既无直接节点也非Base64，尝试按嵌套聚合清单榨取内部真实订阅后丢弃原壳
                          nested = extract_nested_subs(body)
                          if nested:
                              return (u, is_new, False, "未知嵌套清单(已榨取内部订阅)", nested)
                          return (u, is_new, False, "内容为空/无效空壳源", [])
                      if b_low.count("undefined") > 10:
                          return (u, is_new, False, "重度undefined乱码污染源", [])
                      return (u, is_new, True, "OK", [])
              except Exception:
                  return (u, is_new, False, "连接超时/无法访问", [])

          alive_urls = []
          newly_added = []
          extracted_from_templates = []
          with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
              for u, is_new, ok, reason, sub_links in ex.map(check_url_alive, step2_urls):
                  if sub_links:
                      extracted_from_templates.extend(sub_links)
                  if ok:
                      alive_urls.append(u)
                      if is_new:
                          newly_added.append(u)
                  else:
                      if not is_new:
                          add_deleted(reason, u)

          # ⬅️ 对所有榨取出的嵌套订阅进行去重与二次并发探活（仅合格的真实节点订阅源才允许写入 config.yaml）
          if extracted_from_templates:
              existing_canons = {normalize_github(x)[0] for x in alive_urls}
              extra_cands = []
              for su in dict.fromkeys(extracted_from_templates):
                  if normalize_github(su)[0] not in existing_canons:
                      extra_cands.append((su, True))
              if extra_cands:
                  with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                      for u, is_new, ok, reason, _ in ex.map(check_url_alive, extra_cands):
                          if ok and normalize_github(u)[0] not in existing_canons:
                              existing_canons.add(normalize_github(u)[0])
                              alive_urls.append(u)
                              newly_added.append(u)
          # ⬅️ 第6步（折叠汇总报告 & 安全熔断写回）：输出分类折叠日志，确认存活总数 >= 25 后永久更新 config.yaml
          total_deleted = sum(len(v) for v in deleted_groups.values())
          print("\n" + "="*50)
          print(f"🧹 订阅源体检汇总：本地原有 {local_count} 条 | 远程淘金新增 {len(newly_added)} 条 | 淘汰失效 {total_deleted} 条 ➔ 最终保留 {len(alive_urls)} 条")
          print("="*50)
          if newly_added:
              print(f"::group::🌟 [远程淘金新增存活源] 共 {len(newly_added)} 条（已自动写入 config.yaml）")
              for idx, u in enumerate(newly_added, 1):
                  print(f"  {idx}. {u}")
              print("::endgroup::")
          for reason, urls in sorted(deleted_groups.items(), key=lambda x: -len(x[1])):
              print(f"::group::🗑️ [{reason}] 共 {len(urls)} 条（点击展开详情）")
              for idx, u in enumerate(urls, 1):
                  print(f"  {idx}. {u}")
              print("::endgroup::")
          print("="*50 + "\n")
          if len(alive_urls) >= 25 and set(alive_urls) != local_set:
              new_cfg = "".join(header_lines) + "".join([f'  - "{u}"\n' for u in alive_urls])
              with open(cfg_path, "w", encoding="utf-8") as f:
                  f.write(new_cfg)
              print("✨ 已永久更新最新精华版 config/config.yaml！")
          else:
              print("🛡️ 触发安全熔断或订阅源无增减变更，保持原 config/config.yaml 不变。")
