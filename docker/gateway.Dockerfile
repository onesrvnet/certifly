# syntax=docker/dockerfile:1
# The SSH gateway as an image. Build from the repository root:
#   docker build -f docker/gateway.Dockerfile .

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY cli/go.mod cli/go.sum ./
RUN go mod download
COPY cli .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /certifly-gateway ./cmd/certifly-gateway \
  && mkdir /state

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /certifly-gateway /certifly-gateway
# The gateway's keys. Mount a volume here, or everyone gets a host key warning after an update.
COPY --from=build --chown=65532:65532 /state /var/lib/certifly-gateway
USER 65532:65532
EXPOSE 2222
ENTRYPOINT ["/certifly-gateway"]
CMD ["run"]
