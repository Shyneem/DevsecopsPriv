FROM node:24.24.0-alpine3.25 AS build
USER node
WORKDIR /home/node
COPY --chown=node:node package*.json ./
RUN npm ci --ignore-scripts

COPY --chown=node:node . .

ARG VITE_BASE=/grupo4/
ARG VITE_API_URL=/grupo4/api
ENV VITE_BASE=$VITE_BASE
ENV VITE_API_URL=$VITE_API_URL

RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24 AS runtime
USER root
RUN apk upgrade --no-cache
USER 101:101
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build --chown=0:0 /home/node/dist /usr/share/nginx/html

EXPOSE 8080 8443
