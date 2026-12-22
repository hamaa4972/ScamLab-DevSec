# Run ScamLab on Docker Desktop Kubernetes

Use PowerShell from the repository folder. Enable Kubernetes in Docker Desktop
and make sure its context is selected.

```powershell
kubectl config current-context
kubectl get nodes
```

The context should be `docker-desktop`. Stop if it points to another cluster.

## Build and deploy

Build the local image. The deployment uses `imagePullPolicy: Never`, so the
cluster must have the image locally.

```powershell
docker build -t myapp:v1 .
```

Generate local keys if you do not already have a private `.env` file. This
script leaves an existing file unchanged. Keep the file out of Git.

```powershell
python setup_local.py
kubectl create secret generic scamlab-env --from-env-file=.env
kubectl apply -f deployment.yaml
kubectl apply -f service.yaml
kubectl rollout status deployment/scamlab --timeout=180s
kubectl get pods -l app=scamlab
kubectl get service scamlab
```

If `scamlab-env` already exists, use the existing secret or check with its
owner before changing it. The deployment reads `SECRET_KEY` and `FERNET_KEY`
from that secret. The app runs as user 10001 and Kubernetes checks HTTPS `/`
with the `Host: localhost` header.

## Open the homepage

```powershell
kubectl port-forward service/scamlab 5000:5000
```

Open `https://localhost:5000`. The Flask demo uses a self-signed certificate,
so the browser may warn about it. Stop port forwarding with Ctrl+C.

## Observe automatic pod recovery

In this local lab, list the pods and replace `POD_NAME` below with the name of
one ScamLab pod. Delete only that pod, then watch the deployment replace it.

```powershell
kubectl get pods -l app=scamlab
kubectl delete pod POD_NAME
kubectl get pods -l app=scamlab --watch
```

Press Ctrl+C when two pods show `1/1` ready. The deployment maintains two
replicas. Each pod has its own temporary SQLite database, and deleting a pod
loses its local changes. This setup is for the classroom lab.

## Remove the lab resources

When finished, stop port forwarding and remove the deployment and service.
Removing the pods also removes their temporary databases.

```powershell
kubectl delete -f service.yaml
kubectl delete -f deployment.yaml
```

The `scamlab-env` secret remains available for the next deployment. Remove it
only when it is no longer needed with `kubectl delete secret scamlab-env`.
