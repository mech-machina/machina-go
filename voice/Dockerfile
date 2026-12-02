# Build from this directory: docker build -t voiced .
FROM golang:1.24 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/voiced ./cmd/voiced
RUN mkdir /out/cache

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/voiced /voiced
COPY --from=build --chown=nonroot:nonroot /out/cache /var/cache/voice
ENV VOICE_CACHE_DIR=/var/cache/voice
EXPOSE 8080
ENTRYPOINT ["/voiced"]
