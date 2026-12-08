FROM node:22-alpine

RUN mkdir -p /data && chown node:node /data
WORKDIR /app
COPY server.mjs .

USER node
EXPOSE 8080
CMD ["node", "server.mjs"]
