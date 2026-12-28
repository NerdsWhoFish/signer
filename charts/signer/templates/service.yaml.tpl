apiVersion: v1
kind: Service
metadata:
  name: {{ .Release.Name }}
  labels:
    {{- include "signer.selector" . | nindent 4 }}
spec:
  type: ClusterIP
  selector:
    {{- include "signer.selector" . | nindent 4 }}
  ports:
    - name: ssh
      port: 2222
      targetPort: ssh
      protocol: TCP
