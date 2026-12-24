# M122 / ADR-093 -- purpose-built Next.js middleware-authorization target.
#
# CVE-2025-29927 is a version boundary, not a config toggle, so this is two
# images from one source tree: NEXT_PIN=15.2.2 (vulnerable) and 15.2.3 (fixed).
# The two lockfiles differ only in next and its own @next/* packages.
FROM node:20-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0

ARG NEXT_PIN
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /app

COPY pins/${NEXT_PIN}/package.json pins/${NEXT_PIN}/package-lock.json ./
# Optional build secret "ca": extra CA bundle for builds behind a TLS proxy.
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/ca; fi; \
    npm ci --no-audit --no-fund

COPY tsconfig.json middleware.ts ./
COPY app ./app
RUN npx --no-install next build

ENV NODE_ENV=production
USER node
EXPOSE 3000
CMD ["node_modules/.bin/next", "start", "-H", "0.0.0.0", "-p", "3000"]
