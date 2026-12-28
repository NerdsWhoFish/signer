{{- define "signer.selector" -}}
app.kubernetes.io/name: signer
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "signer.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}
