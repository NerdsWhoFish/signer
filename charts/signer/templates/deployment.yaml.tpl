{{- $digest := required "image.digest is required" .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail "image.digest must be a sha256 image digest" -}}
{{- end -}}
{{- $image := printf "%s@%s" (required "image.repository is required" .Values.image.repository) $digest -}}
{{- $config := required "config.existingSecret is required" .Values.config.existingSecret -}}
{{- $proxy := .Values.proxyTLS.existingSecret -}}
{{- $seed := .Values.policy.seedSecret -}}
{{- $requirePolicy := .Values.policy.requireExisting -}}
{{- $keys := .Values.config.keys -}}
{{- if not (kindIs "bool" $requirePolicy) -}}
{{- fail "policy.requireExisting must be a boolean" -}}
{{- end -}}
{{- if and $requirePolicy $seed -}}
{{- fail "policy.requireExisting is incompatible with policy.seedSecret" -}}
{{- end -}}
{{- if and $requirePolicy (or (not $keys) (has "policy.db" $keys)) -}}
{{- fail "policy.requireExisting requires config.keys excluding policy.db" -}}
{{- end -}}
{{- $bao := .Values.transit -}}
{{- if not (and (kindIs "bool" .Values.production) (kindIs "bool" $bao.enabled)) -}}
{{- fail "production and transit.enabled must be booleans" -}}
{{- end -}}
{{- if .Values.production -}}
{{- if not (and $proxy $bao.enabled $requirePolicy) -}}
{{- fail "production requires proxyTLS.existingSecret, transit.enabled and policy.requireExisting" -}}
{{- end -}}
{{- if or (eq $proxy $config) (eq $proxy $bao.wrappedSecret) -}}
{{- fail "production requires a dedicated proxy TLS Secret" -}}
{{- end -}}
{{- if not (and (eq (len $keys) 3) (has "ssh.pub" $keys) (has "working-subkeys.gpg" $keys) (has "server.json" $keys)) -}}
{{- fail "production requires exactly server.json, ssh.pub and working-subkeys.gpg in config.keys" -}}
{{- end -}}
{{- end -}}
{{- if $bao.enabled -}}
{{- if not (regexMatch "^https://[a-zA-Z0-9.-]+(:[0-9]+)?$" $bao.address) -}}
{{- fail "transit.address must be an HTTPS origin" -}}
{{- end -}}
{{- if not (regexMatch "^[^ @]+@sha256:[a-f0-9]{64}$" $bao.image) -}}
{{- fail "transit.image requires a pinned digest" -}}
{{- end -}}
{{- if not (regexMatch "^[a-zA-Z0-9_-]+$" $bao.key) -}}
{{- fail "transit.key must be a single key name" -}}
{{- end -}}
{{- if or (not $keys) (has "worker-passphrase" $keys) (has "pepper" $keys) (has "host" $keys) -}}
{{- fail "transit requires explicit config.keys without worker-passphrase, pepper or host" -}}
{{- end -}}
{{- if or (eq $bao.wrappedSecret $config) (eq $bao.wrappedSecret $seed) -}}
{{- fail "transit.wrappedSecret must be separate from config and policy" -}}
{{- end -}}
{{- end -}}
{{- if and $keys (not (has "server.json" $keys)) -}}
{{- fail "config.keys must include server.json" -}}
{{- end -}}
{{- if and $seed (eq $seed $config) (or (not $keys) (has "policy.db" $keys)) -}}
{{- fail "a shared seed Secret requires config.keys excluding policy.db" -}}
{{- end -}}
{{- if not (has .Values.readiness.mode (list "tcp" "loopback")) -}}
{{- fail "readiness.mode must be tcp or loopback" -}}
{{- end -}}
{{- $loopback := eq .Values.readiness.mode "loopback" -}}
{{- $memory := required "missing memory guard" (.Files.Get "files/check-memory.sh") -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
  labels:
    {{- include "signer.selector" . | nindent 4 }}
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      {{- include "signer.selector" . | nindent 6 }}
  template:
    metadata:
      labels:
        {{- include "signer.selector" . | nindent 8 }}
    spec:
      automountServiceAccountToken: false
      {{- if $bao.enabled }}
      serviceAccountName: {{ required "transit.serviceAccount is required" $bao.serviceAccount | quote }}
      {{- end }}
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      initContainers:
        {{- if or $seed $requirePolicy }}
        - name: {{ ternary "require-policy" "seed-policy" $requirePolicy }}
          image: {{ $image | quote }}
          securityContext:
            {{- include "signer.containerSecurity" . | nindent 12 }}
          resources:
            requests: {cpu: 10m, memory: 16Mi}
            limits: {memory: 32Mi}
          command: ["/bin/sh", "-ec"]
          args:
            - |
              {{- .Files.Get "files/prepare-policy.sh" | nindent 14 }}
            - signer-policy
            - {{ ternary "require-existing" "seed" $requirePolicy }}
          volumeMounts:
            - name: policy
              mountPath: /policy
              {{- if $requirePolicy }}
              readOnly: true
              {{- end }}
            {{- if $seed }}
            - name: policy-seed
              mountPath: /seed
              readOnly: true
            {{- end }}
        {{- end }}
        - name: stage-config
          image: {{ $image | quote }}
          securityContext:
            {{- include "signer.containerSecurity" . | nindent 12 }}
          command: ["/bin/sh", "-ec"]
          args:
            - |
              {{- if .Values.production }}
              {{- $memory | nindent 14 }}
              check_memory /proc/swaps /proc/self/mounts /stage /run/signer
              {{- end }}
              umask 077
              test -s /input/server.json
              mkdir -p /stage/private
              for input in /input/*; do
                if [ -f "$input" ]; then
                  install -m 0600 "$input" "/stage/private/${input##*/}"
                fi
              done
              {{- if $proxy }}
              mkdir -p /stage/private/proxy-tls
              for file in tls.crt tls.key ca.crt; do
                test -s "/proxy/$file"
                install -m 0600 "/proxy/$file" "/stage/private/proxy-tls/$file"
              done
              {{- end }}
          volumeMounts:
            - name: config-source
              mountPath: /input
              readOnly: true
            {{- if $proxy }}
            - {name: proxy-tls, mountPath: /proxy, readOnly: true}
            {{- end }}
            - name: config
              mountPath: /stage
            {{- if .Values.production }}
            - {name: runtime, mountPath: /run/signer, readOnly: true}
            {{- end }}
        {{- if $bao.enabled }}
        - name: unwrap-transit
          image: {{ $bao.image | quote }}
          securityContext:
            {{- include "signer.containerSecurity" . | nindent 12 }}
          resources:
            requests: {cpu: 10m, memory: 32Mi}
            limits: {memory: 128Mi}
          command: ["/bin/sh", "-ec"]
          args:
            - |
              {{- if .Values.production }}
              {{- $memory | nindent 14 }}
              check_memory /proc/swaps /proc/self/mounts /stage /run/signer
              {{- end }}
              {{- .Files.Get "files/unwrap-transit.sh" | nindent 14 }}
          env:
            - name: BAO_ADDR
              value: {{ $bao.address | quote }}
            - name: BAO_CACERT
              value: /auth/ca.crt
            - name: BAO_ROLE
              value: {{ required "transit.role is required" $bao.role | quote }}
            - name: TRANSIT_KEY
              value: {{ $bao.key | quote }}
          volumeMounts:
            - {name: transit-auth, mountPath: /auth, readOnly: true}
            - {name: transit-wrapped, mountPath: /wrapped, readOnly: true}
            - {name: config, mountPath: /stage}
            {{- if .Values.production }}
            - {name: runtime, mountPath: /run/signer, readOnly: true}
            {{- end }}
        {{- end }}
      containers:
        - name: signer
          image: {{ $image | quote }}
          {{- if .Values.production }}
          command:
            - /bin/sh
            - -ec
            - |
              {{- $memory | nindent 14 }}
              check_memory /proc/swaps /proc/self/mounts /etc/signer /run/signer
              exec /usr/bin/signer "$@"
            - signer-start
          {{- end }}
          args:
            - serve
            - --config
            - /etc/signer/server.json
            {{- if $proxy }}
            - --proxy-tls-dir
            - /etc/signer/proxy-tls
            {{- end }}
          {{- if or .Values.telemetry.otlpEndpoint $loopback }}
          env:
            {{- with .Values.telemetry.otlpEndpoint }}
            - name: SIGNER_OTLP_ENDPOINT
              value: {{ . | quote }}
            {{- end }}
            {{- if $loopback }}
            - name: POD_IP
              valueFrom:
                fieldRef:
                  fieldPath: status.podIP
            {{- end }}
          {{- end }}
          securityContext:
            {{- include "signer.containerSecurity" . | nindent 12 }}
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
          ports:
            - name: ssh
              containerPort: 2222
              protocol: TCP
          readinessProbe:
            {{- if $loopback }}
            exec:
              command:
                - /bin/sh
                - -ec
                - test -n "$POD_IP" && nc -z -w 1 127.0.0.1 2222 && ! nc -z -w 1 "$POD_IP" 2222
            timeoutSeconds: 3
            {{- else }}
            tcpSocket:
              port: ssh
            {{- end }}
          volumeMounts:
            - name: config
              mountPath: /etc/signer
              subPath: private
              readOnly: true
            - name: runtime
              mountPath: /run/signer
            - name: policy
              mountPath: /var/lib/signer
              {{- if or $seed $requirePolicy }}
              subPath: private
              {{- end }}
      volumes:
        {{- if $bao.enabled }}
        - name: transit-auth
          projected:
            sources:
              - serviceAccountToken:
                  audience: {{ required "transit.audience is required" $bao.audience | quote }}
                  expirationSeconds: 600
                  path: token
              - configMap:
                  name: {{ required "transit.caConfigMap is required" $bao.caConfigMap | quote }}
                  items: [{key: ca.crt, path: ca.crt}]
        - name: transit-wrapped
          secret:
            secretName: {{ required "transit.wrappedSecret is required" $bao.wrappedSecret | quote }}
            items:
              - {key: pepper, path: pepper}
              - {key: worker-passphrase, path: worker-passphrase}
              - {key: host, path: host}
        {{- end }}
        {{- if $proxy }}
        - name: proxy-tls
          secret:
            secretName: {{ $proxy | quote }}
            items:
              - {key: ca.crt, path: ca.crt}
              - {key: tls.crt, path: tls.crt}
              - {key: tls.key, path: tls.key}
        {{- end }}
        - name: config-source
          secret:
            secretName: {{ $config | quote }}
            {{- with $keys }}
            items:
              {{- range . }}
              {{- if not (regexMatch "^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$" .) }}
              {{- fail "config.keys must contain flat filenames" }}
              {{- end }}
              - key: {{ . | quote }}
                path: {{ . | quote }}
              {{- end }}
            {{- end }}
            # Only the staging container mounts this volume. No Pod-wide fsGroup
            # is needed, so Kubernetes leaves the policy volume's modes alone.
            defaultMode: 0444
        {{- if $seed }}
        - name: policy-seed
          secret:
            secretName: {{ $seed | quote }}
            defaultMode: 0444
            items:
              - key: policy.db
                path: policy.db
        {{- end }}
        - name: config
          emptyDir:
            medium: Memory
            sizeLimit: 2Mi
        - name: runtime
          emptyDir:
            medium: Memory
            sizeLimit: 64Mi
        - name: policy
          persistentVolumeClaim:
            claimName: {{ required "policy.existingClaim is required" .Values.policy.existingClaim | quote }}
