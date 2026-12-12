# Dossier relay as a container, for any host that isn't Azure App Service.
#   docker build -t dossier-relay .
#   docker run -d --restart unless-stopped -p 127.0.0.1:8080:8080 \
#     -e RELAY_NAME=relay.example.net \
#     -e POLICY_OPERATOR="Your name" -e POLICY_CONTACT="privacy@example.com" dossier-relay
# RELAY_NAME is the public host name apps use: signed requests are bound to it.
# Put HTTPS in front of it (see README.md). Run one copy only: the relay keeps its state in memory.
# Pinned by digest (27 Nov 2026), so a changed image under the same tag is never built in.
# To update: docker buildx imagetools inspect node:24-alpine, then put its digest here.
FROM node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5
WORKDIR /relay
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-fund --no-audit
COPY server.js privacy.html ./
USER node
ENV PORT=8080 NODE_ENV=production
# 2.0: mailboxes and the file store survive restarts when /data is a volume (docker run -v …:/data).
ENV RELAY_DATA=/data
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8080/health >/dev/null || exit 1
CMD ["node", "server.js"]
