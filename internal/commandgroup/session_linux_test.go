package commandgroup

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSessionPath(t *testing.T) {
	const legacy = `12:freezer:/
11:cpuset:/
10:devices:/system.slice
9:memory:/system.slice/example.service
8:pids:/system.slice/example.service
7:hugetlb:/
6:rdma:/
5:perf_event:/
4:cpu,cpuacct:/
3:net_cls,net_prio:/
2:blkio:/
1:name=systemd:/system.slice/example.service
`
	const task = `11:hugetlb:/ecs/task/container
10:perf_event:/ecs/task/container
9:pids:/ecs/task/container
8:cpuset:/ecs/task/container
7:blkio:/ecs/task/container
6:freezer:/ecs/task/container
5:net_cls,net_prio:/ecs/task/container
4:memory:/ecs/task/container
3:devices:/ecs/task/container
2:cpu,cpuacct:/ecs/task/container
1:name=systemd:/ecs/task/container
`
	const hybrid = `12:memory:/user.slice
11:devices:/user.slice
10:hugetlb:/
9:blkio:/user.slice
8:freezer:/user/example/0
7:cpu,cpuacct:/user.slice
6:pids:/user.slice/user-20001.slice/session-149.scope
5:perf_event:/
4:net_cls,net_prio:/
3:cpuset:/
2:rdma:/
1:name=systemd:/user.slice/user-20001.slice/session-149.scope
0::/user.slice/user-20001.slice/session-149.scope
`
	for _, tc := range []struct{ name, data, want, unified string }{
		{"service", legacy, "/system.slice/example.service", ""},
		{"task", task, "/ecs/task/container", ""},
		{"unified", "0::/system.slice/cron.service\n", "/system.slice/cron.service", "/system.slice/cron.service"},
		{"hybrid", hybrid, "/user.slice/user-20001.slice/session-149.scope", "/user.slice/user-20001.slice/session-149.scope"},
		{"different paths", "0::/a\n1:name=systemd:/b\n", "/a", "/a"},
		{"reverse order", "1:name=systemd:/b\n0::/a\n", "/a", "/a"},
		{"unified service with root", "1:name=systemd:/\n0::/system.slice/example.service\n", "/system.slice/example.service", "/system.slice/example.service"},
		{"unified path with invalid service", "0::/a\n1:name=systemd:relative\n", "/a", "/a"},
		{"service with root", legacy + "0::/\n", "/system.slice/example.service", "/"},
		{"service with invalid unified path", legacy + "0::/../x\n", "", ""},
		{"service with relative unified path", legacy + "0::x\n", "", ""},
		{"service with empty unified path", legacy + "0::\n", "", ""},
		{"both root", "1:name=systemd:/\n0::/\n", "/", "/"},
		{"root", "0::/\n", "/", "/"},
		{"invalid service", "0::/\n1:name=systemd:relative\n", "", "/"},
		{"missing hierarchy", "bad:name=systemd:/a\n0::/\n", "", "/"},
		{"empty unified path", "0::\n", "", ""},
		{"missing path", "1:name=systemd\n0::/\n", "", "/"},
		{"duplicate", "1:name=systemd:/a\n2:name=systemd:/b\n", "", ""},
		{"controller list", "2:cpu,name=systemd:/a:b\n", "/a:b", ""},
		{"other controller", "2:name=systemd-test:/a\n", "", ""},
		{"invalid", "1:name=systemd:/a/../b\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sessionPath(tc.data))
			assert.Equal(t, tc.unified, unifiedPath(tc.data))
		})
	}
}
