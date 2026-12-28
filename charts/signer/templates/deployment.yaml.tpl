{{- $digest := required "image.digest is required" .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail "image.digest must be a sha256 image digest" -}}
{{- end -}}
{{- $image := printf "%s@%s" (required "image.repository is required" .Values.image.repository) $digest -}}
{{- $config := required "config.existingSecret is required" .Values.config.existingSecret -}}
{{- $seed := .Values.policy.seedSecret -}}
{{- $keys := .Values.config.keys -}}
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
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      initContainers:
        {{- if $seed }}
        - name: seed-policy
          image: {{ $image | quote }}
          securityContext:
            {{- include "signer.containerSecurity" . | nindent 12 }}
          resources:
            requests: {cpu: 10m, memory: 16Mi}
            limits: {memory: 32Mi}
          command: ["/bin/sh", "-ec"]
          args:
            - |
              {{- .Files.Get "files/seed-policy.sh" | nindent 14 }}
          volumeMounts:
            - name: policy
              mountPath: /policy
            - name: policy-seed
              mountPath: /seed
              readOnly: true
        {{- end }}
        - name: stage-config
          image: {{ $image | quote }}
          securityContext:
            {{- include "signer.containerSecurity" . | nindent 12 }}
          command: ["/bin/sh", "-ec"]
          args:
            - |
              umask 077
              test -s /input/server.json
              mkdir -p /stage/private
              for input in /input/*; do
                if [ -f "$input" ]; then
                  install -m 0600 "$input" "/stage/private/${input##*/}"
                fi
              done
          volumeMounts:
            - name: config-source
              mountPath: /input
              readOnly: true
            - name: config
              mountPath: /stage
      containers:
        - name: signer
          image: {{ $image | quote }}
          args: ["serve", "--config", "/etc/signer/server.json"]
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
              {{- if $seed }}
              subPath: private
              {{- end }}
      volumes:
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
