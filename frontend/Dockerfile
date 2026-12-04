# Build context: repository root.
FROM node:22-alpine AS build
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund --fetch-retries=8 --fetch-timeout=180000
COPY frontend/ ./
RUN npx ng build --configuration production

FROM nginxinc/nginx-unprivileged:1.27-alpine
USER root
RUN apk add --no-cache openssl && rm -f /etc/nginx/conf.d/default.conf
COPY frontend/nginx/nginx.conf /etc/nginx/nginx.conf
COPY frontend/nginx/site.conf.template /etc/nginx/templates/site.conf.template
COPY frontend/nginx/10-tls.sh /docker-entrypoint.d/10-tls.sh
COPY --from=build /src/dist/dfir-web /usr/share/nginx/html
RUN chmod 0755 /docker-entrypoint.d/10-tls.sh
USER 101
ENV NGINX_ENVSUBST_OUTPUT_DIR=/tmp/nginx MAX_UPLOAD=20g API_UPSTREAM=api:8000
EXPOSE 8443
