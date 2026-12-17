FROM node:24.12.0-alpine@sha256:c921b97d4b74f51744057454b306b418cf693865e73b8100559189605f6955b8
WORKDIR /app
COPY lib ./lib
COPY ca.js node.js topology.json topology.docker.json ./
USER node
CMD ["node", "node.js"]
