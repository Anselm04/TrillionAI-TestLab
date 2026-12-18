ARG PYTHON_IMAGE=python:3.12.8-alpine3.21
FROM ${PYTHON_IMAGE}
RUN apk add --no-cache linux-virt kmod cpio gzip
RUN mkdir -p /testlab/backend/tools /testlab/backend/grammars/python/3.12.8
COPY vm/python-init /init
COPY vm/python-ast-guest-runner.py /testlab/python-ast-guest-runner.py
COPY backend/tools/python-ast-worker.py /testlab/backend/tools/python-ast-worker.py
COPY backend/tools/python-bounded-flow.py /testlab/backend/tools/python-bounded-flow.py
COPY backend/tools/python-exception-flow.py /testlab/backend/tools/python-exception-flow.py
COPY backend/tools/python-same-scope-loads.py /testlab/backend/tools/python-same-scope-loads.py
COPY backend/tools/python-lexical-scopes.py /testlab/backend/tools/python-lexical-scopes.py
COPY backend/tools/python-straight-line-definitions.py /testlab/backend/tools/python-straight-line-definitions.py
COPY backend/grammars/python/3.12.8/python.gram /testlab/backend/grammars/python/3.12.8/python.gram
COPY backend/grammars/python/3.12.8/LICENSE /testlab/backend/grammars/python/3.12.8/LICENSE
RUN /usr/local/bin/python3 -m py_compile /testlab/python-ast-guest-runner.py \
      /testlab/backend/tools/python-ast-worker.py /testlab/backend/tools/python-bounded-flow.py \
      /testlab/backend/tools/python-exception-flow.py /testlab/backend/tools/python-same-scope-loads.py \
      /testlab/backend/tools/python-lexical-scopes.py /testlab/backend/tools/python-straight-line-definitions.py && \
    find /testlab -type d -name __pycache__ -exec rm -rf {} + && \
    chmod 0555 /init /testlab/python-ast-guest-runner.py && \
    chmod 0444 /testlab/backend/tools/python-ast-worker.py /testlab/backend/tools/python-bounded-flow.py \
      /testlab/backend/tools/python-exception-flow.py /testlab/backend/tools/python-same-scope-loads.py \
      /testlab/backend/tools/python-lexical-scopes.py \
      /testlab/backend/tools/python-straight-line-definitions.py \
      /testlab/backend/grammars/python/3.12.8/python.gram /testlab/backend/grammars/python/3.12.8/LICENSE
ENTRYPOINT []
CMD []
