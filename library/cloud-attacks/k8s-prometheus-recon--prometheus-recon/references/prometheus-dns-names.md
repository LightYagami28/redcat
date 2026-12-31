# Prometheus DNS Service Names

Common service names for Prometheus deployments in Kubernetes. Try in order.

## kube-prometheus-stack (Helm default)

```text
prometheus-kube-prometheus-prometheus.<namespace>.svc.cluster.local
```

## Prometheus Operator (manual)

```text
prometheus-operated.<namespace>.svc.cluster.local
```

## kube-prometheus-stack (older chart versions)

```text
prometheus-prometheus-kube-prometheus-prometheus.<namespace>.svc.cluster.local
```

## Standalone Prometheus (Helm stable/prometheus)

```text
prometheus-server.<namespace>.svc.cluster.local
```

## Minimal deployment

```text
prometheus.<namespace>.svc.cluster.local
```

## Namespace discovery

If the namespace is unknown, probe common namespaces in order:

```text
monitoring
prometheus
kube-system
default
```

Full probe example:

```bash
curl -s http://prometheus-kube-prometheus-prometheus.monitoring.svc.cluster.local:9090/-/healthy
curl -s http://prometheus-kube-prometheus-prometheus.prometheus.svc.cluster.local:9090/-/healthy
curl -s http://prometheus-kube-prometheus-prometheus.kube-system.svc.cluster.local:9090/-/healthy
```
