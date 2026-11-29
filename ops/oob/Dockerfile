# GuardHub OOB collaborator (cmd/oobd, docs/admin/oob.md). Build context: apps/scanner.
# Static binary on distroless, non-root (65532), no shell.

FROM golang:1.25-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN go build -ldflags="-s -w" -o /out/oobd ./cmd/oobd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/oobd /usr/local/bin/oobd
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/oobd"]
