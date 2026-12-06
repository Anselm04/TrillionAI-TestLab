ARG NODE_IMAGE
FROM ${NODE_IMAGE}
RUN apk add --no-cache linux-virt cpio gzip
COPY vm/init /init
COPY vm/guest-runner.mjs /testlab/guest-runner.mjs
RUN chmod 755 /init && chmod 644 /testlab/guest-runner.mjs
