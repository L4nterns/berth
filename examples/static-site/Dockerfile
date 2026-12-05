FROM nginxinc/nginx-unprivileged:1.27-alpine

# Route nginx runtime temp/cache paths into /tmp so this image runs cleanly under readonly_rootfs=true.
USER 0
RUN sed -i '/^http {/a \    client_body_temp_path /tmp/client_temp;\n    proxy_temp_path /tmp/proxy_temp;\n    fastcgi_temp_path /tmp/fastcgi_temp;\n    uwsgi_temp_path /tmp/uwsgi_temp;\n    scgi_temp_path /tmp/scgi_temp;' /etc/nginx/nginx.conf
USER 101

COPY index.html /usr/share/nginx/html/index.html
EXPOSE 8080
