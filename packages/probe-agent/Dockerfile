# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY *.go ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/probe-agent .

FROM scratch
COPY --from=builder /out/probe-agent /probe-agent

USER 65532:65532
ENV PROBE_SUPPORTS_ICMP=false
EXPOSE 8080

ENTRYPOINT ["/probe-agent"]
