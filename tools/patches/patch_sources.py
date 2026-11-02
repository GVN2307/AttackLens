from pathlib import Path

sources_path = Path("config/sources.yaml")
content = sources_path.read_text(encoding="utf-8")

target = """    # pam_unix auth failure: outcome failure but action other, so it is not double-counted with the
    # 'Failed password' line sshd / sudo write for the same attempt
    - process_regex: '^(?:sshd|sudo|su|login)$'
      regex: '^pam_unix\\([^)]*:auth\\): authentication failure;.*?rhost=(\\S*)\\s+user=(\\S+)'
      action: other
      outcome: failure
      fields: {src_ip: 1, user: 2}"""

replacement = """    - process: sshd
      regex: '^authentication failure;.*?rhost=([^\\s;]+).*?\\buser=(\\S+)'
      action: login_failed
      outcome: failure
      fields: {src_ip: 1, user: 2}
      const: {dst_port: "22", logon_type: "10"}
    - process: sshd
      regex: '^authentication failure;.*?rhost=([^\\s;]+)'
      action: login_failed
      outcome: failure
      fields: {src_ip: 1}
      const: {dst_port: "22", logon_type: "10", user: "root"}
    - process: sshd
      regex: '^check pass; user unknown'
      action: login_failed
      outcome: failure
      const: {dst_port: "22", logon_type: "10", user: "unknown"}
    # pam_unix auth failure: outcome failure but action other, so it is not double-counted with the
    # 'Failed password' line sshd / sudo write for the same attempt
    - process_regex: '^(?:sshd|sudo|su|login)$'
      regex: '^pam_unix\\([^)]*:auth\\): authentication failure;.*?rhost=(\\S*)\\s+user=(\\S+)'
      action: other
      outcome: failure
      fields: {src_ip: 1, user: 2}"""

content_norm = content.replace("\r\n", "\n")
target_norm = target.replace("\r\n", "\n")
repl_norm = replacement.replace("\r\n", "\n")

if target_norm in content_norm:
    new_content = content_norm.replace(target_norm, repl_norm, 1)
    sources_path.write_text(new_content, encoding="utf-8")
    print("SUCCESS: config/sources.yaml patched for sshd PAM auth failure!")
else:
    print("ERROR: Target text not found in config/sources.yaml")
