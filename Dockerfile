# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src

# Версия, коммит и дата попадают в internal/version через ldflags.
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

ENV CGO_ENABLED=0 \
    GOOS=linux

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN go build \
    -trimpath \
    -ldflags "-s -w \
      -X cms/internal/version.Version=${VERSION} \
      -X cms/internal/version.Commit=${COMMIT} \
      -X cms/internal/version.Date=${DATE}" \
    -o /out/cms ./cmd/cms

# distroless: без shell и пакетного менеджера, пользователь nonroot (uid 65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cms /cms
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/cms"]
