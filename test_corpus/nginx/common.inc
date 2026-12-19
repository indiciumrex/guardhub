# Shared by the lab's nginx targets: a static page, real 404s, no version.
server_tokens off;
root /usr/share/nginx/html;
location = / { try_files /index.html =404; }
# a valid security contact file (security_txt: nothing to report)
location = /.well-known/security.txt { default_type text/plain; return 200 "Contact: mailto:security@example.test\nExpires: 2099-12-31T23:59:59Z\n"; }
location / { return 404; }
