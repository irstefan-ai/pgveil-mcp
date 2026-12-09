FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY dist ./dist
USER node
ENTRYPOINT ["node", "/app/dist/cli.mjs"]
