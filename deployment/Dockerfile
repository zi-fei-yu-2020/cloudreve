FROM node:22-bookworm-slim AS frontend
WORKDIR /src/assets
RUN corepack enable && corepack prepare yarn@1.22.22 --activate
COPY assets/package.json assets/yarn.lock ./
RUN yarn install --frozen-lockfile --non-interactive --network-timeout 300000
COPY assets/ ./
COPY deployment/frontend/SignIn.tsx src/component/Pages/Login/Signin/SignIn.tsx
COPY deployment/frontend/ExternalCallback.tsx src/component/Pages/Login/Signin/ExternalCallback.tsx
COPY deployment/frontend/router.tsx src/router/index.tsx
COPY deployment/frontend/Photo.tsx src/component/Viewers/ImageViewer/react-photo-view/Photo.tsx
RUN node -e "let fs=require('fs');let p=require('./package.json');p.version='4.14.0';fs.writeFileSync('package.json',JSON.stringify(p,null,2))" && \
    NODE_OPTIONS=--max-old-space-size=8192 yarn build

FROM golang:1.26.5-bookworm AS backend
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends zip && rm -rf /var/lib/apt/lists/*
ENV GOPROXY=https://goproxy.cn,direct
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
COPY --from=frontend /src/assets/build ./assets/build
RUN zip -qr application/statics/assets.zip assets/build && \
    CGO_ENABLED=0 go build -ldflags='-s -w' -o /cloudreve .

FROM cloudreve/cloudreve:latest
COPY --from=backend /cloudreve /cloudreve/cloudreve
