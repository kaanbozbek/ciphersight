package analyzers

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// YAMLStructural parses YAML documents and inspects Kubernetes, cert-manager, OpenShift and Ansible
// constructs. Secret *values* are never copied into observations: evidence is synthesized.
type YAMLStructural struct{}

// Name implements Analyzer.
func (YAMLStructural) Name() string { return "yaml" }

// Supports implements Analyzer.
func (YAMLStructural) Supports(f *File) bool { return f.Lang == LangYAML }

func mapGet(n *yaml.Node, key string) *yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = n.Content[0]
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func yamlPath(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		n = mapGet(n, k)
		if n == nil {
			return nil
		}
	}
	return n
}

func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// IsHelmTemplate reports whether YAML contains Go template directives.
func IsHelmTemplate(b []byte) bool {
	return bytes.Contains(b, []byte("{{")) && bytes.Contains(b, []byte("}}"))
}

// Analyze implements Analyzer.
func (YAMLStructural) Analyze(f *File, pack *rules.Pack, res *Result) {
	if IsHelmTemplate(f.Content) {
		res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "helm/go-template YAML not rendered; structural analysis skipped (lexical rules still applied)"))
		res.Notes = append(res.Notes, "Helm templates are not rendered: values injected at deploy time are not analysed.")
		return
	}
	dec := yaml.NewDecoder(bytes.NewReader(f.Content))
	docs := 0
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			res.Unsupported = append(res.Unsupported, domain_unsupported(f.Path, "YAML parse error; structural analysis incomplete"))
			break
		}
		docs++
		if docs > 500 {
			break
		}
		y := yamlCtx{f: f, pack: pack, res: res}
		y.doc(&doc)
	}
	res.Analyzers = append(res.Analyzers, "yaml")
}

type yamlCtx struct {
	f    *File
	pack *rules.Pack
	res  *Result
}

func (y *yamlCtx) emit(ruleID string, n *yaml.Node, evidence string, caps map[string]string, rat ...string) {
	if y.pack.Get(ruleID) == nil {
		return
	}
	line := 1
	if n != nil {
		line = n.Line
	}
	if caps == nil {
		caps = map[string]string{}
	}
	y.res.Observations = append(y.res.Observations, Observation{RuleID: ruleID, Line: line, Evidence: evidence, Synthetic: true, Captures: caps, Method: "yaml", Rationale: rat})
}

func (y *yamlCtx) doc(doc *yaml.Node) {
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind == yaml.SequenceNode { // Ansible playbook / task list
		y.walkAnsible(root, 0)
		return
	}
	kind := scalar(mapGet(root, "kind"))
	api := scalar(mapGet(root, "apiVersion"))
	name := scalar(yamlPath(root, "metadata", "name"))
	switch {
	case kind == "Ingress":
		y.ingress(root, name)
	case kind == "Secret":
		y.secret(root, name)
	case kind == "Certificate" && strings.HasPrefix(api, "cert-manager.io"):
		y.certManager(root, name)
	case kind == "Route" && strings.HasPrefix(api, "route.openshift.io"):
		y.route(root, name)
	case kind == "DestinationRule" && strings.HasPrefix(api, "networking.istio.io"):
		for _, n := range []*yaml.Node{yamlPath(root, "spec", "trafficPolicy", "tls", "mode")} {
			if scalar(n) == "DISABLE" {
				y.emit("CL-ISTIO-001", n, "DestinationRule "+name+": trafficPolicy.tls.mode=DISABLE", map[string]string{"mode": "DISABLE"})
			}
		}
	case kind == "PeerAuthentication" && strings.HasPrefix(api, "security.istio.io"):
		if n := yamlPath(root, "spec", "mtls", "mode"); scalar(n) == "DISABLE" || scalar(n) == "PERMISSIVE" {
			y.emit("CL-ISTIO-002", n, "PeerAuthentication "+name+": mtls.mode="+scalar(n), map[string]string{"mode": scalar(n)})
		}
	case kind == "List":
		if items := mapGet(root, "items"); items != nil && items.Kind == yaml.SequenceNode {
			for _, it := range items.Content {
				y.doc(it)
			}
		}
	}
}

func (y *yamlCtx) ingress(root *yaml.Node, name string) {
	tls := yamlPath(root, "spec", "tls")
	if tls != nil && tls.Kind == yaml.SequenceNode && len(tls.Content) > 0 {
		for _, t := range tls.Content {
			secret := scalar(mapGet(t, "secretName"))
			hosts := 0
			if h := mapGet(t, "hosts"); h != nil {
				hosts = len(h.Content)
			}
			y.emit("CL-K8S-INGRESS-001", t, "Ingress "+name+": TLS termination (secretName="+secret+", hosts="+strconv.Itoa(hosts)+")",
				map[string]string{"secret": secret})
		}
	} else {
		y.emit("CL-K8S-INGRESS-001", mapGet(root, "kind"), "Ingress "+name+": no spec.tls section", map[string]string{"notls": "true"},
			"No TLS section: traffic may be plaintext unless TLS terminates upstream (load balancer/mesh).")
	}
	ann := yamlPath(root, "metadata", "annotations")
	if ann != nil && ann.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(ann.Content); i += 2 {
			k, v := ann.Content[i].Value, ann.Content[i+1]
			switch {
			case strings.HasSuffix(k, "/ssl-protocols"):
				y.emit("CL-K8S-INGRESS-002", v, "Ingress "+name+": "+k+": "+v.Value, map[string]string{"protocols": v.Value})
			case strings.HasSuffix(k, "/ssl-ciphers"):
				y.emit("CL-K8S-INGRESS-003", v, "Ingress "+name+": "+k+": "+v.Value, map[string]string{"ciphers": v.Value})
			}
		}
	}
}

func (y *yamlCtx) secret(root *yaml.Node, name string) {
	typ := scalar(mapGet(root, "type"))
	data := mapGet(root, "data")
	sdata := mapGet(root, "stringData")
	if typ == "kubernetes.io/tls" {
		y.emit("CL-K8S-SECRET-001", mapGet(root, "kind"), "Secret "+name+" (type kubernetes.io/tls) referenced; values not recorded", nil)
	}
	for _, d := range []*yaml.Node{data, sdata} {
		if d == nil || d.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(d.Content); i += 2 {
			k, v := d.Content[i].Value, d.Content[i+1]
			if !(strings.HasSuffix(k, ".key") || strings.Contains(strings.ToLower(k), "private")) || v.Value == "" {
				continue
			}
			raw := v.Value
			if d == data {
				if dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(raw), "")); err == nil {
					raw = string(dec)
				}
			}
			if strings.Contains(raw, "PRIVATE KEY-----") {
				alg, bits := describePrivateKey([]byte(raw))
				y.emit("CL-K8S-SECRET-002", v, "Secret "+name+": key "+k+" contains private key material [REDACTED]",
					map[string]string{"alg": alg, "bits": bits})
			}
		}
	}
}

func (y *yamlCtx) certManager(root *yaml.Node, name string) {
	pk := yamlPath(root, "spec", "privateKey")
	alg := scalar(mapGet(pk, "algorithm"))
	size := scalar(mapGet(pk, "size"))
	var rat []string
	node := pk
	if node == nil {
		node = mapGet(root, "spec")
	}
	if alg == "" {
		alg = "RSA"
		rat = append(rat, "spec.privateKey.algorithm not set: cert-manager defaults to RSA.")
	}
	caps := map[string]string{"alg": alg}
	switch strings.ToUpper(alg) {
	case "RSA":
		if size == "" {
			size = "2048"
			rat = append(rat, "spec.privateKey.size not set: cert-manager defaults to 2048 for RSA.")
		}
		caps["bits"] = size
	case "ECDSA":
		if size == "" {
			size = "256"
			rat = append(rat, "spec.privateKey.size not set: cert-manager defaults to 256 (P-256) for ECDSA.")
		}
		caps["curve"] = map[string]string{"256": "P-256", "384": "P-384", "521": "P-521"}[size]
	}
	y.emit("CL-K8S-CERTMGR-001", node, "cert-manager Certificate "+name+": privateKey algorithm="+alg+" size="+size, caps, rat...)
}

func (y *yamlCtx) route(root *yaml.Node, name string) {
	tls := yamlPath(root, "spec", "tls")
	if tls == nil {
		y.emit("CL-OCP-ROUTE-001", mapGet(root, "kind"), "Route "+name+": no spec.tls (plain HTTP route)", map[string]string{"notls": "true"},
			"Route has no TLS configuration; traffic to the router is plaintext.")
		return
	}
	term := scalar(mapGet(tls, "termination"))
	y.emit("CL-OCP-ROUTE-001", tls, "Route "+name+": TLS termination="+term, map[string]string{"termination": term})
	if pol := mapGet(tls, "insecureEdgeTerminationPolicy"); scalar(pol) == "Allow" {
		y.emit("CL-OCP-ROUTE-002", pol, "Route "+name+": insecureEdgeTerminationPolicy=Allow", nil)
	}
	if k := mapGet(tls, "key"); k != nil && strings.Contains(k.Value, "PRIVATE KEY-----") {
		alg, bits := describePrivateKey([]byte(k.Value))
		y.emit("CL-K8S-SECRET-002", k, "Route "+name+": spec.tls.key contains private key material [REDACTED]", map[string]string{"alg": alg, "bits": bits})
	}
}

// walkAnsible inspects task lists for community.crypto key modules.
func (y *yamlCtx) walkAnsible(n *yaml.Node, depth int) {
	if depth > 6 || n == nil {
		return
	}
	switch n.Kind {
	case yaml.SequenceNode:
		for _, c := range n.Content {
			y.walkAnsible(c, depth+1)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i].Value, n.Content[i+1]
			if strings.HasSuffix(k, "openssl_privatekey") && v.Kind == yaml.MappingNode {
				typ := scalar(mapGet(v, "type"))
				size := scalar(mapGet(v, "size"))
				curve := scalar(mapGet(v, "curve"))
				var rat []string
				if typ == "" {
					typ = "RSA"
					rat = append(rat, "type not set: module default RSA assumed.")
				}
				if strings.EqualFold(typ, "RSA") && size == "" {
					size = "4096"
					rat = append(rat, "size not set: module default 4096 assumed.")
				}
				y.emit("CL-ANSIBLE-KEY-001", n.Content[i], "Ansible "+k+": type="+typ+" size="+size+" curve="+curve,
					map[string]string{"alg": typ, "bits": size, "curve": curve}, rat...)
			}
			if k == "tasks" || k == "block" || k == "pre_tasks" || k == "post_tasks" || k == "handlers" {
				y.walkAnsible(v, depth+1)
			}
		}
	}
}
