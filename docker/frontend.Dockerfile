FROM node:22-alpine AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html vite.config.js ./
COPY public ./public
COPY src ./src

# The pilot replays CICIDS2017; never fabricate traffic when the API is down.
ARG VITE_DEMO_MODE=true
ARG VITE_DEMO_FALLBACK=false
ENV VITE_DEMO_MODE=$VITE_DEMO_MODE \
    VITE_DEMO_FALLBACK=$VITE_DEMO_FALLBACK

RUN npm run build


FROM nginxinc/nginx-unprivileged:alpine

ENV BACKEND_URL=http://backend:8000

COPY docker/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /app/dist /usr/share/nginx/html

EXPOSE 8080
