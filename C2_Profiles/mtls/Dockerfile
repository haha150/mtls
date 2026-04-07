FROM golang:1.23 AS builder

WORKDIR /Mythic/

COPY [".", "."]

RUN make build

FROM alpine

COPY --from=builder /main /main
COPY --from=builder /mythic_mtls_server /mythic_mtls_server

WORKDIR /Mythic/

COPY [".", "."]

CMD cp /main . && cd mtls/c2_code && cp /mythic_mtls_server . && cd /Mythic && ./main
