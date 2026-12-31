# syntax=docker/dockerfile:1

FROM golang:1.21-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build \
	-trimpath \
	-ldflags "-s -w -X github.com/I-invincib1e/httli/cmd.Version=${VERSION}" \
	-o /out/httli \
	./cmd/httli/main.go

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/httli /usr/local/bin/httli

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/httli"]
CMD ["serve", "--addr", ":8080", "--db", "/data/httli.db", "--audit", "/data/audit.jsonl"]
