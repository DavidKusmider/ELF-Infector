# syntax=docker/dockerfile:1
FROM nginx:stable-alpine AS assets
WORKDIR /site
COPY web/index.html web/theme.css web/inspect.js web/inter.woff2 web/OFL.txt ./
RUN for asset in index.html theme.css inspect.js inter.woff2 OFL.txt; do \
      test -s "$asset" || exit 1; chmod 0444 "$asset"; \
    done

FROM nginx:stable-alpine
COPY --from=assets /site/ /srv/observatory/public/
COPY --chmod=0444 deploy/nginx.conf /srv/observatory/nginx.conf
USER 101:101
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["nginx", "-e", "stderr", "-p", "/srv/observatory/", "-c", "nginx.conf", "-g", "daemon off;"]
