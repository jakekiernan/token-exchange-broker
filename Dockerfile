# syntax=docker/dockerfile:1

FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/broker ./cmd/broker

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/broker /app/broker
COPY configs/docker.yaml /app/configs/docker.yaml
COPY policies/demo.cedar /app/policies/demo.cedar
USER nonroot:nonroot
EXPOSE 8082
ENTRYPOINT ["/app/broker"]
CMD ["-config", "/app/configs/docker.yaml"]
