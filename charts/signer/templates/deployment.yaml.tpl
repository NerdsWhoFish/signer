{{- $digest := required "image.digest is required" .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail "image.digest must be a sha256 image digest" -}}
{{- end -}}
{{- $image := printf "%s@%s" (required "image.repository is required" .Values.image.repository) $digest -}}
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
          securityContext:
            {{- include "signer.containerSecurity" . | nindent 12 }}
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
          ports:
            - name: ssh
              containerPort: 2222
              protocol: TCP
          readinessProbe:
            tcpSocket:
              port: ssh
          volumeMounts:
            - name: config
              mountPath: /etc/signer
              subPath: private
              readOnly: true
            - name: runtime
              mountPath: /run/signer
            - name: policy
              mountPath: /var/lib/signer
      volumes:
        - name: config-source
          secret:
            secretName: {{ required "config.existingSecret is required" .Values.config.existingSecret | quote }}
            # Only the staging container mounts this volume. No Pod-wide fsGroup
            # is needed, so Kubernetes leaves the policy volume's modes alone.
            defaultMode: 0444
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
