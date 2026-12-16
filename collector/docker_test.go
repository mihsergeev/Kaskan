//go:build linux

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Ответы API Docker - синтетические, в формате Docker 29.

const infoJSON = `{"ServerVersion":"29.10.0","Driver":"overlayfs","CgroupVersion":"2",
"SecurityOptions":["name=apparmor,profile=default","name=seccomp,profile=builtin","name=cgroupns"],
"LiveRestoreEnabled":false,"Swarm":{"LocalNodeState":"inactive"},
"RegistryConfig":{"InsecureRegistryCIDRs":["127.0.0.0/8","::1/128","10.20.30.0/24"],
"IndexConfigs":{"docker.io":{"Secure":true},"registry.example.invalid:5000":{"Secure":false}}}}`

func TestDaemonInfo(t *testing.T) {
	var info infoDoc
	if err := json.Unmarshal([]byte(infoJSON), &info); err != nil {
		t.Fatal(err)
	}
	d := daemonFromInfo(info)
	if d.StorageDriver != "overlayfs" || d.Rootless || !d.Iptables || !d.ICC {
		t.Fatalf("daemon: %+v", d)
	}
	if strings.Join(d.InsecureRegistries, ",") != "10.20.30.0/24,registry.example.invalid:5000" {
		t.Fatalf("insecure: %v", d.InsecureRegistries)
	}
	applyDaemonJSON(&d, []byte(`{"hosts":["unix:///var/run/docker.sock","tcp://0.0.0.0:2375"],"icc":false,
		"no-new-privileges":true,"userns-remap":"default","iptables":true}`))
	if strings.Join(d.TCPHosts, ",") != "tcp://0.0.0.0:2375" || d.ICC || !d.NoNewPrivileges || !d.UsernsRemap {
		t.Fatalf("daemon.json: %+v", d)
	}
	hosts := unitTCPHosts([]byte("[Service]\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://192.0.2.5:2376 --tlsverify\n"))
	if strings.Join(hosts, ",") != "tcp://192.0.2.5:2376,tlsverify" {
		t.Fatalf("unit: %v", hosts)
	}
}

const inspectJSON = `{"Id":"4f1c2b3a5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70","Name":"/ops-agent",
"Image":"sha256:abc123","State":{"Status":"running","Running":true,"Pid":4242},
"Config":{"Image":"example.invalid/ops-agent:latest","User":"","Labels":{"com.docker.compose.project":"ops"}},
"HostConfig":{"Privileged":true,"CapAdd":["CAP_SYS_ADMIN","NET_ADMIN"],"NetworkMode":"host","PidMode":"host",
"IpcMode":"private","ReadonlyRootfs":false,"SecurityOpt":["apparmor=unconfined"],"Devices":[{"PathOnHost":"/dev/kmsg"}],
"RestartPolicy":{"Name":"always"}},
"Mounts":[{"Type":"bind","Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock","RW":true}],
"NetworkSettings":{"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"18080"},{"HostIp":"::","HostPort":"18080"}]}},
"GraphDriver":{"Data":null}}`

func TestContainerInspect(t *testing.T) {
	var doc inspectDoc
	if err := json.Unmarshal([]byte(inspectJSON), &doc); err != nil {
		t.Fatal(err)
	}
	c := containerFromInspect(doc)
	if c.Name != "ops-agent" || c.ID != "4f1c2b3a5d6e" || !c.Privileged || c.NetworkMode != "host" || c.PidMode != "host" {
		t.Fatalf("container: %+v", c)
	}
	if strings.Join(c.CapAdd, ",") != "SYS_ADMIN,NET_ADMIN" || c.Compose != "ops" || c.Devices[0] != "/dev/kmsg" {
		t.Fatalf("caps/compose/devices: %+v", c)
	}
	if len(c.Mounts) != 1 || c.Mounts[0].Source != "/var/run/docker.sock" || !c.Mounts[0].RW {
		t.Fatalf("mounts: %+v", c.Mounts)
	}
	if len(c.Ports) != 2 || c.Ports[0].HostPort != 18080 || c.Ports[0].ContainerPort != 8080 || c.Ports[0].Proto != "tcp" {
		t.Fatalf("ports: %+v", c.Ports)
	}
	// rootfs ищется только по абсолютным путям без "..": данные демона - тоже ввод
	doc.GraphDriver.Data = map[string]string{"MergedDir": "../../etc"}
	if rootfsOf(doc) != "" {
		t.Fatal("relative MergedDir accepted")
	}
}

func TestMountsWithID(t *testing.T) {
	id := "48bd5864a473a86d46ef3e9e748dcd9076119c3d0262286c43ed7e724272b366"
	info := "116 48 0:54 / /var/lib/docker/rootfs/overlayfs/" + id + " rw,relatime shared:39 - overlay overlay rw,lowerdir=/x\n" +
		"117 48 0:55 / /mnt/other rw - ext4 /dev/sdb1 rw\n"
	got := mountsWithID([]byte(info), id)
	if len(got) != 1 || got[0] != "/var/lib/docker/rootfs/overlayfs/"+id {
		t.Fatalf("got %v", got)
	}
	if len(mountsWithID([]byte(info), "short")) != 0 {
		t.Fatal("short id matched")
	}
}
