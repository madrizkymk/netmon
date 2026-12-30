FROM golang:1.27-alpine AS build
WORKDIR /src
COPY kode-sumber/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /ftu-monitor .

FROM alpine:3.22
# tzdata: jam WIB. Perintah ping sudah ada di alpine.
RUN apk add --no-cache tzdata && mkdir /data
COPY --from=build /ftu-monitor /usr/local/bin/ftu-monitor
VOLUME /data
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD wget -qO /dev/null http://127.0.0.1:8090/api/status || exit 1
CMD ["ftu-monitor", "-dir", "/data", "-addr", ":8090", "-syslog", ":514", "-stdout"]
