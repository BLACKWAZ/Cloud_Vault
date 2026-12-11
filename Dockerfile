FROM node:24-alpine

RUN apk add --no-cache openssl

WORKDIR /app

COPY package*.json ./
RUN npm install --omit=dev

COPY src ./src
COPY public ./public
COPY scripts ./scripts

RUN mkdir -p /app/data /app/certs && chown -R node:node /app

USER node

EXPOSE 3000 3443

ENV HOST=0.0.0.0
ENV HTTP_PORT=3000
ENV HTTPS_PORT=3443
ENV DATA_DIR=/app/data
ENV CERTS_DIR=/app/certs

CMD ["node", "src/server.js"]
