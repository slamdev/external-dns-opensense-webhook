# external-dns-opensense-webhook

external-dns args:

```yaml
- --provider=webhook
- --webhook-provider-url=http://localhost:8888
- --managed-record-types=A
- --registry=noop
```

webhook sidecar:

```yaml
- name: opnsense
  image: ghcr.io/slamdev/external-dns-opensense-webhook:latest
  ports:
    - name: http-osn
      containerPort: 8888
    - name: monitoring-osn
      containerPort: 8080
  resources:
    requests:
      cpu: 10m
      memory: 50Mi
  env:
    - name: APP_OPNSENSE_URL
      value: https://example.com
    - name: APP_OPNSENSE_INSECURE
      value: "true"
    - name: APP_OPNSENSE_APIKEY
      value: your-api-key
    - name: APP_OPNSENSE_APISECRET
      value: your-api-secret
    - name: APP_DRYRUN
      value: "false"
  startupProbe:
    httpGet:
      path: /ready
      port: monitoring
  livenessProbe:
    httpGet:
      path: /live
      port: monitoring
  readinessProbe:
    httpGet:
      path: /ready
      port: monitoring
```

Unbound record description is used to identify the records' ownership.
