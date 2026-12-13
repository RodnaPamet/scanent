#!/usr/bin/env bash
# Checks the chart's two DNS value sets on a cluster whose network plugin
# enforces NetworkPolicy. CI runs it in the `chart-install` job, after
# kind-test.sh, on the same kind cluster (#18).
#
#   deploy/kind-dns-test.sh <image-repository> <image-tag>
#
# The image is used only to run node in the probe pods, so it must already be
# in the cluster's nodes, as for kind-test.sh. It uses `kubectl` (the current
# context), `helm` and `jq`. It pulls one image into the cluster:
# NodeLocal DNSCache's own, pinned by digest below.
#
# Each probe is a pod that asks for kubernetes.default.svc.cluster.local and
# prints ANSWERED, BLOCKED (a timeout or a refusal) or the error it got. Four
# namespaces, each with the chart installed under the scanner's labels:
#
#   base       ci/base-values.yaml
#   openshift  ci/base-values.yaml + ci/openshift-dns-values.yaml
#   nodelocal  ci/base-values.yaml + ci/nodelocal-dns-values.yaml
#   linklocal  ci/base-values.yaml + only 169.254.20.10/32 named
#
# It checks, in order:
#
#   1. the base values: a pod with the scanner's labels gets an answer from
#      the cluster's DNS, the kube-dns pods behind their Service;
#   2. OpenShift's DNS, by a stand-in: CoreDNS in the openshift-dns namespace,
#      carrying the operator's pod label, listening on 5353 behind a Service on
#      53, as OpenShift's dns-default is. A pod with no policy gets an answer
#      from it; one with the scanner's labels under the OpenShift values does;
#      one under the base values does not. This is not OpenShift: its
#      security context constraints and its own network plugin are untested;
#   3. NodeLocal DNSCache, the real one: the node-local-dns DaemonSet in its
#      default iptables mode, answering on 169.254.20.10 and on the kube-dns
#      Service address. A pod with no policy gets an answer from
#      169.254.20.10; one with the scanner's labels under the NodeLocal values
#      does; one under the base values does not. Then the scanner's own
#      resolver, the kube-dns Service address the cache now answers on: it
#      gets an answer under the NodeLocal values, which name that address too,
#      and none when the link-local address is the only one named.
#
# When a pod with no policy gets no answer, or a pod under the base values does
# get one, the probe proves nothing and the script fails.
#
#   KEEP=1  leave the namespaces and the DaemonSet in place afterwards
set -euo pipefail

REPOSITORY="${1:?usage: kind-dns-test.sh <image-repository> <image-tag>}"
TAG="${2:?usage: kind-dns-test.sh <image-repository> <image-tag>}"
IMAGE="$REPOSITORY:$TAG"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART="$HERE/helm/scanent"
NS_BASE="scanent-dns-base-$$"
NS_OPENSHIFT="scanent-dns-openshift-$$"
NS_NODELOCAL="scanent-dns-nodelocal-$$"
NS_LINKLOCAL="scanent-dns-linklocal-$$"
# The OpenShift value set names this namespace, so the stand-in lives in it.
STANDIN_NS="openshift-dns"
NODELOCAL_IP="169.254.20.10"
NODE_CACHE_IMAGE="registry.k8s.io/dns/k8s-dns-node-cache@sha256:8b9a78d101a1845e08521b33856b1bd26021233c6a1fad994f60c967a519d201" # 1.26.7
NAME="kubernetes.default.svc.cluster.local"

fail() {
    echo "FAIL $*" >&2
    for ns in "$NS_BASE" "$NS_OPENSHIFT" "$NS_NODELOCAL" "$NS_LINKLOCAL" "$STANDIN_NS"; do
        echo "--- pods in $ns" >&2
        kubectl -n "$ns" get pods -o wide >&2 || true
    done
    echo "--- the OpenShift stand-in's log" >&2
    kubectl -n "$STANDIN_NS" logs deployment/dns-default --tail 30 >&2 || true
    echo "--- node-local-dns" >&2
    kubectl -n kube-system get pods -l k8s-app=scanent-node-local-dns -o wide >&2 || true
    kubectl -n kube-system logs -l k8s-app=scanent-node-local-dns --tail 30 >&2 || true
    exit 1
}
cleanup() {
    if [ "${KEEP:-}" != "1" ]; then
        kubectl delete namespace "$NS_BASE" "$NS_OPENSHIFT" "$NS_NODELOCAL" "$NS_LINKLOCAL" "$STANDIN_NS" --wait=false > /dev/null 2>&1 || true
        kubectl -n kube-system delete daemonset scanent-node-local-dns --wait=false > /dev/null 2>&1 || true
        kubectl -n kube-system delete configmap scanent-node-local-dns > /dev/null 2>&1 || true
        kubectl -n kube-system delete service scanent-kube-dns-upstream > /dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

namespace() {
    kubectl create namespace "$1" > /dev/null
    # The default service account is made a moment after the namespace (kind-test.sh).
    for _ in $(seq 60); do kubectl -n "$1" get serviceaccount default > /dev/null 2>&1 && break; sleep 1; done
    kubectl -n "$1" get serviceaccount default > /dev/null 2>&1 || fail "the namespace $1's default service account was not created"
}

install() {
    local ns="$1" set="$2" extra=()
    [ -n "$set" ] && extra=(-f "$CHART/ci/$set-values.yaml")
    shift 2
    extra+=("$@")
    helm install scanent "$CHART" --namespace "$ns" -f "$CHART/ci/base-values.yaml" "${extra[@]}" \
        --set image.repository="$REPOSITORY" --set image.tag="$TAG" --set image.pullPolicy=Never --set strict=true \
        > "/dev/null" 2> "${TMPDIR:-/tmp}/kind-dns-helm-$$.log" || { cat "${TMPDIR:-/tmp}/kind-dns-helm-$$.log" >&2; fail "helm install into $ns failed"; }
}

# One probe pod, run to completion; its log is the answer.
#   probe <namespace> <name> <labelled: yes|no> <server, or empty for the pod's own resolver>
probe() {
    local ns="$1" name="$2" labelled="$3" server="$4" labels=""
    if [ "$labelled" = "yes" ]; then
        labels="    app.kubernetes.io/name: scanent
    app.kubernetes.io/instance: scanent
    app.kubernetes.io/component: scanner"
    fi
    # It waits before it asks: a policy takes a moment to reach a new pod
    # (kind-test.sh). Then up to five tries, two seconds apart; one answer is
    # enough to print ANSWERED.
    local script="
const { Resolver } = require('node:dns').promises;
const ask = async () => {
    const r = new Resolver({ timeout: 3000, tries: 1 });
    if ('$server' !== '') r.setServers(['$server']);
    try {
        const a = await r.resolve4('$NAME');
        return a.length > 0 ? 'ANSWERED' : 'EMPTY';
    } catch (e) {
        return e.code === 'ETIMEOUT' || e.code === 'ECONNREFUSED' ? 'BLOCKED' : 'ERROR ' + e.code;
    }
};
setTimeout(async () => {
    let last = '';
    for (let i = 0; i < 5; i++) {
        last = await ask();
        if (last === 'ANSWERED') break;
        await new Promise((r) => setTimeout(r, 2000));
    }
    console.log(last);
    process.exit(0);
}, 10000);
"
    kubectl -n "$ns" apply -f - > /dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels:
    scanent-test: dns-probe
$labels
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
  containers:
    - name: node
      image: $IMAGE
      imagePullPolicy: Never
      command: ["node", "-e", $(printf '%s' "$script" | jq -Rs .)]
      securityContext:
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
YAML
    local phase=""
    for _ in $(seq 1 90); do
        phase="$(kubectl -n "$ns" get pod "$name" -o jsonpath='{.status.phase}' 2> /dev/null || true)"
        if [ "$phase" = "Succeeded" ] || [ "$phase" = "Failed" ]; then break; fi
        sleep 2
    done
    [ "$phase" = "Succeeded" ] || { kubectl -n "$ns" logs "$name" >&2 || true; fail "the probe $ns/$name ended as '$phase', not Succeeded"; }
    kubectl -n "$ns" logs "$name"
}

# expect <what was asked> <expected> <got>
expect() {
    if [ "$3" = "$2" ]; then
        echo "ok   $1: $3"
    else
        fail "$1: expected $2, got $3"
    fi
}

KUBE_DNS_IP="$(kubectl -n kube-system get service kube-dns -o jsonpath='{.spec.clusterIP}')"
[ -n "$KUBE_DNS_IP" ] || fail "the kube-dns Service's address could not be read"
# The NodeLocal value set names the kube-dns address kubeadm and kind give.
grep -qx "      - $KUBE_DNS_IP/32" "$CHART/ci/nodelocal-dns-values.yaml" \
    || fail "the kube-dns Service is at $KUBE_DNS_IP, which ci/nodelocal-dns-values.yaml does not name"
COREDNS_IMAGE="$(kubectl -n kube-system get deployment coredns -o jsonpath='{.spec.template.spec.containers[0].image}')"
[ -n "$COREDNS_IMAGE" ] || fail "the cluster's CoreDNS image could not be read"

echo "== 1. the base values and the cluster's own DNS"
namespace "$NS_BASE"
install "$NS_BASE" ""
expect "a pod with the scanner's labels, base values, its own resolver ($KUBE_DNS_IP)" ANSWERED \
    "$(probe "$NS_BASE" base-own yes "")"

echo "== 2. OpenShift's DNS, by a stand-in"
namespace "$STANDIN_NS"
kubectl -n "$STANDIN_NS" apply -f - > /dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata:
  name: dns-default
data:
  Corefile: |
    .:5353 {
        errors
        ready :8181
        forward . $KUBE_DNS_IP
    }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dns-default
spec:
  replicas: 1
  selector:
    matchLabels:
      dns.operator.openshift.io/daemonset-dns: default
  template:
    metadata:
      labels:
        dns.operator.openshift.io/daemonset-dns: default
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
      containers:
        - name: dns
          image: $COREDNS_IMAGE
          imagePullPolicy: IfNotPresent
          args: ["-conf", "/etc/coredns/Corefile"]
          # Ready only once CoreDNS serves, so a crash fails the rollout below.
          readinessProbe:
            httpGet: { path: /ready, port: 8181 }
            periodSeconds: 2
          ports:
            - { name: dns, containerPort: 5353, protocol: UDP }
            - { name: dns-tcp, containerPort: 5353, protocol: TCP }
          # The CoreDNS binary carries the file capability NET_BIND_SERVICE,
          # and a binary whose file capabilities are outside the bounding set
          # is refused at exec: the cluster's own CoreDNS adds it for that.
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
              add: [NET_BIND_SERVICE]
          volumeMounts:
            - { name: config, mountPath: /etc/coredns }
      volumes:
        - name: config
          configMap:
            name: dns-default
---
apiVersion: v1
kind: Service
metadata:
  name: dns-default
spec:
  selector:
    dns.operator.openshift.io/daemonset-dns: default
  ports:
    - { name: dns, port: 53, targetPort: 5353, protocol: UDP }
    - { name: dns-tcp, port: 53, targetPort: 5353, protocol: TCP }
YAML
kubectl -n "$STANDIN_NS" rollout status deployment/dns-default --timeout=120s > /dev/null || fail "the OpenShift DNS stand-in did not start"
STANDIN_IP="$(kubectl -n "$STANDIN_NS" get service dns-default -o jsonpath='{.spec.clusterIP}')"
[ -n "$STANDIN_IP" ] || fail "the stand-in's Service address could not be read"
namespace "$NS_OPENSHIFT"
install "$NS_OPENSHIFT" openshift-dns
expect "a pod with no policy, the stand-in ($STANDIN_IP:53 to 5353)" ANSWERED \
    "$(probe "$NS_OPENSHIFT" openshift-open no "$STANDIN_IP")"
expect "a pod with the scanner's labels, OpenShift values, the stand-in" ANSWERED \
    "$(probe "$NS_OPENSHIFT" openshift-scanner yes "$STANDIN_IP")"
expect "a pod with the scanner's labels, base values, the stand-in" BLOCKED \
    "$(probe "$NS_BASE" base-standin yes "$STANDIN_IP")"

echo "== 3. NodeLocal DNSCache"
# The upstream Service and the Corefile follow the project's own manifest
# (kubernetes/kubernetes, cluster/addons/dns/nodelocaldns), iptables mode: the
# cache binds the link-local address and the kube-dns Service address on each
# node, and asks kube-dns through a second Service of its own, so it does not
# ask itself.
kubectl -n kube-system apply -f - > /dev/null <<YAML
apiVersion: v1
kind: Service
metadata:
  name: scanent-kube-dns-upstream
spec:
  selector:
    k8s-app: kube-dns
  ports:
    - { name: dns, port: 53, targetPort: 53, protocol: UDP }
    - { name: dns-tcp, port: 53, targetPort: 53, protocol: TCP }
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: scanent-node-local-dns
data:
  Corefile: |
    .:53 {
        errors
        cache 30
        bind $NODELOCAL_IP $KUBE_DNS_IP
        forward . __PILLAR__CLUSTER__DNS__ {
            force_tcp
        }
        health $NODELOCAL_IP:8080
    }
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: scanent-node-local-dns
spec:
  selector:
    matchLabels:
      k8s-app: scanent-node-local-dns
  template:
    metadata:
      labels:
        k8s-app: scanent-node-local-dns
    spec:
      hostNetwork: true
      dnsPolicy: Default
      tolerations:
        - operator: Exists
      containers:
        - name: node-cache
          image: $NODE_CACHE_IMAGE
          args: ["-localip", "$NODELOCAL_IP,$KUBE_DNS_IP", "-conf", "/etc/Corefile", "-upstreamsvc", "scanent-kube-dns-upstream"]
          securityContext:
            capabilities:
              add: [NET_ADMIN]
          volumeMounts:
            - { name: xtables-lock, mountPath: /run/xtables.lock }
            - { name: config, mountPath: /etc/coredns }
      volumes:
        - name: xtables-lock
          hostPath:
            path: /run/xtables.lock
            type: FileOrCreate
        - name: config
          configMap:
            name: scanent-node-local-dns
            items:
              - { key: Corefile, path: Corefile.base }
YAML
kubectl -n kube-system rollout status daemonset/scanent-node-local-dns --timeout=180s > /dev/null || fail "node-local-dns did not start"
namespace "$NS_NODELOCAL"
install "$NS_NODELOCAL" nodelocal-dns
expect "a pod with no policy, the node's cache ($NODELOCAL_IP)" ANSWERED \
    "$(probe "$NS_NODELOCAL" nodelocal-open no "$NODELOCAL_IP")"
expect "a pod with the scanner's labels, NodeLocal values, the node's cache" ANSWERED \
    "$(probe "$NS_NODELOCAL" nodelocal-scanner yes "$NODELOCAL_IP")"
expect "a pod with the scanner's labels, base values, the node's cache" BLOCKED \
    "$(probe "$NS_BASE" base-nodelocal yes "$NODELOCAL_IP")"
# In iptables mode the cache also answers on the kube-dns Service address, which
# the pods' resolv.conf names. The policy sees that address, not a kube-dns pod,
# so the link-local address alone leaves the scanner's own lookups dropped.
expect "a pod with the scanner's labels, NodeLocal values, its own resolver ($KUBE_DNS_IP, answered by the cache)" ANSWERED \
    "$(probe "$NS_NODELOCAL" nodelocal-own yes "")"
namespace "$NS_LINKLOCAL"
install "$NS_LINKLOCAL" "" --set "networkPolicy.dns.cidrs={$NODELOCAL_IP/32}"
expect "a pod with the scanner's labels, the link-local address alone, its own resolver" BLOCKED \
    "$(probe "$NS_LINKLOCAL" linklocal-own yes "")"

echo "kind-dns-test: passed"
