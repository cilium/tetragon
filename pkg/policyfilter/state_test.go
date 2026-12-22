// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !nok8s && !windows

package policyfilter

import (
	"maps"
	"sync"
	"testing"
	"uuid"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	slimv1 "github.com/cilium/tetragon/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/tetragon/pkg/labels"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/podhelpers"
)

func TestState(t *testing.T) {
	s, err := New(true)
	if err != nil {
		t.Skipf("failed to inialize policy filter state: %s", err)
	}
	defer s.Close()

	err = s.AddPolicy(PolicyID(2), "ns1", &slimv1.LabelSelector{}, &slimv1.LabelSelector{}, nil)
	require.NoError(t, err)
	err = s.AddPolicy(PolicyID(3), "ns2", &slimv1.LabelSelector{}, &slimv1.LabelSelector{}, nil)
	require.NoError(t, err)
	err = s.AddPolicy(PolicyID(4), "ns3", &slimv1.LabelSelector{}, &slimv1.LabelSelector{}, nil)
	require.NoError(t, err)

	pod1 := PodID(uuid.New())
	cgidi1 := CgroupID(2001)
	err = s.AddPodContainer(pod1, "ns2", nil, "cont1", cgidi1, podhelpers.ContainerInfo{Name: "main1", Repo: "repo1"})
	require.NoError(t, err)
	cgidi2 := CgroupID(2002)
	err = s.AddPodContainer(pod1, "ns2", nil, "cont2", cgidi2, podhelpers.ContainerInfo{Name: "main2", Repo: "repo2"})
	require.NoError(t, err)

	pod2 := PodID(uuid.New())
	cgidi3 := CgroupID(1001)
	err = s.AddPodContainer(pod2, "ns1", nil, "cont3", cgidi3, podhelpers.ContainerInfo{Name: "main3", Repo: "repo3"})
	require.NoError(t, err)

	cgidi4 := CgroupID(3001)
	pod3 := PodID(uuid.New())
	err = s.AddPodContainer(pod3, "ns3", nil, "cont4", cgidi4, podhelpers.ContainerInfo{Name: "main4", Repo: "repo4"})
	require.NoError(t, err)
	pod4 := PodID(uuid.New())
	cgidi5 := CgroupID(3002)
	err = s.AddPodContainer(pod4, "ns3", nil, "cont5", cgidi5, podhelpers.ContainerInfo{Name: "main5", Repo: "repo5"})
	require.NoError(t, err)
	cgidi6 := CgroupID(3003)
	err = s.AddPodContainer(pod4, "ns3", nil, "cont6", cgidi6, podhelpers.ContainerInfo{Name: "main6", Repo: "repo6"})
	require.NoError(t, err)

	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {1001},
		3:                 {2001, 2002},
		4:                 {3001, 3002, 3003},
		uint64(AllPodsID): {1001, 2001, 2002, 3001, 3002, 3003},
	})

	err = s.DelPodContainer(pod2, "cont3")
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {},
		3:                 {2001, 2002},
		4:                 {3001, 3002, 3003},
		uint64(AllPodsID): {2001, 2002, 3001, 3002, 3003},
	})

	err = s.DelPolicy(PolicyID(2))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		3:                 {2001, 2002},
		4:                 {3001, 3002, 3003},
		uint64(AllPodsID): {2001, 2002, 3001, 3002, 3003},
	})

	err = s.DelPolicy(PolicyID(3))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		4:                 {3001, 3002, 3003},
		uint64(AllPodsID): {2001, 2002, 3001, 3002, 3003},
	})

	err = s.DelPod(pod4)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		4:                 {3001},
		uint64(AllPodsID): {2001, 2002, 3001},
	})

	err = s.DelPolicy(PolicyID(4))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {2001, 2002, 3001},
	})

	require.Empty(t, s.policies)
	require.Len(t, s.pods, 3)

	err = s.DelPod(pod1)
	require.NoError(t, err)
	err = s.DelPod(pod2)
	require.NoError(t, err)
	err = s.DelPod(pod3)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {},
	})

	require.Empty(t, s.policies)
	require.Empty(t, s.pods)
}

func TestStateAllPodsPolicyEntry(t *testing.T) {
	s, err := New(true)
	if err != nil {
		t.Skipf("failed to initialize policy filter state: %s", err)
	}
	defer s.Close()

	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {},
	})

	pod1 := PodID(uuid.New())
	cgid1 := CgroupID(4001)
	err = s.AddPodContainer(pod1, "ns1", nil, "cont1", cgid1, podhelpers.ContainerInfo{Name: "main1", Repo: "repo1"})
	require.NoError(t, err)

	pod2 := PodID(uuid.New())
	cgid2 := CgroupID(4002)
	err = s.AddPodContainer(pod2, "ns2", nil, "cont2", cgid2, podhelpers.ContainerInfo{Name: "main2", Repo: "repo2"})
	require.NoError(t, err)

	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {4001, 4002},
	})

	err = s.AddPolicy(PolicyID(2), "ns2", &slimv1.LabelSelector{}, &slimv1.LabelSelector{}, nil)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {4002},
		uint64(AllPodsID): {4001, 4002},
	})

	err = s.DelPolicy(PolicyID(2))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {4001, 4002},
	})

	err = s.DelPodContainer(pod1, "cont1")
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {4002},
	})

	err = s.DelPod(pod2)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {},
	})
}

func TestStateAllPodsPolicyEntryWithoutCgroupMap(t *testing.T) {
	s, err := New(false)
	if err != nil {
		t.Skipf("failed to inialize policy filter state: %s", err)
	}
	defer s.Close()

	pod := PodID(uuid.New())
	cgid := CgroupID(5001)
	err = s.AddPodContainer(pod, "ns1", nil, "cont1", cgid, podhelpers.ContainerInfo{Name: "main1", Repo: "repo1"})
	require.NoError(t, err)

	dump, err := s.pfMap.readAll()
	require.NoError(t, err)
	require.Equal(t, map[PolicyID]map[CgroupID]struct{}{
		AllPodsID: {cgid: {}},
	}, dump.Policy)
	require.Nil(t, dump.Cgroup)

	err = s.DelPodContainer(pod, "cont1")
	require.NoError(t, err)

	dump, err = s.pfMap.readAll()
	require.NoError(t, err)
	require.Equal(t, map[PolicyID]map[CgroupID]struct{}{
		AllPodsID: {},
	}, dump.Policy)
	require.Nil(t, dump.Cgroup)
}

// TestStateContainerCgroupIDReplacement checks that when the runtime hook reports a new cgroup id
// for a known container (e.g., when the container is restored from a checkpoint),
// the new id replaces the old one instead of accumulating in the policy maps.
func TestStateContainerCgroupIDReplacement(t *testing.T) {
	s, err := New(true)
	if err != nil {
		t.Skipf("failed to initialize policy filter state: %s", err)
	}
	defer s.Close()

	// policy 2 matches all containers in ns1
	err = s.AddPolicy(PolicyID(2), "ns1", &slimv1.LabelSelector{}, &slimv1.LabelSelector{}, nil)
	require.NoError(t, err)
	// policy 3 matches only the "main" container in ns1
	err = s.AddPolicy(PolicyID(3), "ns1", &slimv1.LabelSelector{}, &slimv1.LabelSelector{
		MatchLabels: map[string]string{"name": "main"},
	}, nil)
	require.NoError(t, err)

	pod := PodID(uuid.New())
	mainInfo := podhelpers.ContainerInfo{Name: "main", Repo: "repo1"}
	sidecarInfo := podhelpers.ContainerInfo{Name: "sidecar", Repo: "repo2"}
	err = s.AddPodContainer(pod, "ns1", nil, "main-id", CgroupID(6001), mainInfo)
	require.NoError(t, err)
	err = s.AddPodContainer(pod, "ns1", nil, "sidecar-id", CgroupID(6002), sidecarInfo)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {6001, 6002},
		3:                 {6001},
		uint64(AllPodsID): {6001, 6002},
	})

	// same container id and cgroup id: nothing changes
	err = s.AddPodContainer(pod, "ns1", nil, "main-id", CgroupID(6001), mainInfo)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {6001, 6002},
		3:                 {6001},
		uint64(AllPodsID): {6001, 6002},
	})

	// the main container is restored twice, each time in a new cgroup
	err = s.AddPodContainer(pod, "ns1", nil, "main-id", CgroupID(6003), mainInfo)
	require.NoError(t, err)
	err = s.AddPodContainer(pod, "ns1", nil, "main-id", CgroupID(6004), mainInfo)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {6002, 6004},
		3:                 {6004},
		uint64(AllPodsID): {6002, 6004},
	})

	// the sidecar container is restored in a new cgroup
	err = s.AddPodContainer(pod, "ns1", nil, "sidecar-id", CgroupID(6005), sidecarInfo)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {6004, 6005},
		3:                 {6004},
		uint64(AllPodsID): {6004, 6005},
	})

	require.Len(t, s.pods, 1)
	require.Len(t, s.pods[0].containers, 2)

	err = s.DelPodContainer(pod, "main-id")
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {6005},
		3:                 {},
		uint64(AllPodsID): {6005},
	})

	err = s.DelPod(pod)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {},
		3:                 {},
		uint64(AllPodsID): {},
	})
}

func TestStateHostSelector(t *testing.T) {
	s, err := New(true)
	if err != nil {
		t.Skipf("failed to inialize policy filter state: %s", err)
	}
	defer s.Close()

	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {},
	})

	pod1 := PodID(uuid.New())
	cgid1 := CgroupID(4001)
	err = s.AddPodContainer(pod1, "ns1", nil, "cont1", cgid1, podhelpers.ContainerInfo{Name: "main1", Repo: "repo1"})
	require.NoError(t, err)

	pod2 := PodID(uuid.New())
	cgid2 := CgroupID(4002)
	err = s.AddPodContainer(pod2, "ns2", nil, "cont2", cgid2, podhelpers.ContainerInfo{Name: "main2", Repo: "repo2"})
	require.NoError(t, err)

	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {4001, 4002},
	})

	err = s.AddPolicy(PolicyID(2), "", nil, nil, &slimv1.LabelSelector{})
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		uint64(AllPodsID): {4001, 4002},
	})

	// Pod namespace and hostSelector (with NamespacedPolicy)
	// If podSelector or containerSelector is nil no pods will match.
	err = s.AddPolicy(PolicyID(3), "ns1", &slimv1.LabelSelector{}, &slimv1.LabelSelector{}, &slimv1.LabelSelector{})
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		3:                 {4001, HostSelectorMode},
		uint64(AllPodsID): {4001, 4002},
	})

	// Pod namespace and hostSelector (with podSelector)
	// If podSelector or containerSelector is nil no pods will match.
	err = s.AddPolicy(PolicyID(4), "", &slimv1.LabelSelector{
		MatchExpressions: []slimv1.LabelSelectorRequirement{{
			Key:      "k8s:io.kubernetes.pod.namespace",
			Operator: slimv1.LabelSelectorOpIn,
			Values:   []string{"ns1"},
		}},
	}, &slimv1.LabelSelector{}, &slimv1.LabelSelector{})
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		3:                 {4001, HostSelectorMode},
		4:                 {4001, HostSelectorMode},
		uint64(AllPodsID): {4001, 4002},
	})

	// Pod namespace and hostSelector (with NamespacedPolicy) but with nil podSelector
	// This will not match any pods/containers.
	err = s.AddPolicy(PolicyID(5), "ns1", nil, &slimv1.LabelSelector{}, &slimv1.LabelSelector{})
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		3:                 {4001, HostSelectorMode},
		4:                 {4001, HostSelectorMode},
		5:                 {HostSelectorMode},
		uint64(AllPodsID): {4001, 4002},
	})

	// Pod namespace and hostSelector (with podSelector) but with nil containerSelector
	// This will not match any pods/containers.
	err = s.AddPolicy(PolicyID(6), "ns1", &slimv1.LabelSelector{
		MatchExpressions: []slimv1.LabelSelectorRequirement{{
			Key:      "k8s:io.kubernetes.pod.namespace",
			Operator: slimv1.LabelSelectorOpIn,
			Values:   []string{"ns1"},
		}},
	}, nil, &slimv1.LabelSelector{})
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		3:                 {4001, HostSelectorMode},
		4:                 {4001, HostSelectorMode},
		5:                 {HostSelectorMode},
		6:                 {HostSelectorMode},
		uint64(AllPodsID): {4001, 4002},
	})

	// Delete cont1 from pod1. cgid1 should be removed.
	err = s.DelPodContainer(pod1, "cont1")
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		3:                 {HostSelectorMode},
		4:                 {HostSelectorMode},
		5:                 {HostSelectorMode},
		6:                 {HostSelectorMode},
		uint64(AllPodsID): {4002},
	})

	// Create pod3 with new cgid3. Check that the correct policies applied.
	pod3 := PodID(uuid.New())
	cgid3 := CgroupID(4003)
	err = s.AddPodContainer(pod3, "ns1", nil, "cont1", cgid3, podhelpers.ContainerInfo{Name: "main1", Repo: "repo1"})
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		3:                 {4003, HostSelectorMode},
		4:                 {4003, HostSelectorMode},
		5:                 {HostSelectorMode},
		6:                 {HostSelectorMode},
		uint64(AllPodsID): {4003, 4002},
	})

	// Delete pod2. cgid2 should be removed.
	err = s.DelPod(pod2)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		2:                 {HostSelectorMode},
		3:                 {4003, HostSelectorMode},
		4:                 {4003, HostSelectorMode},
		5:                 {HostSelectorMode},
		6:                 {HostSelectorMode},
		uint64(AllPodsID): {4003},
	})

	// Delete policy 2.
	err = s.DelPolicy(PolicyID(2))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		3:                 {4003, HostSelectorMode},
		4:                 {4003, HostSelectorMode},
		5:                 {HostSelectorMode},
		6:                 {HostSelectorMode},
		uint64(AllPodsID): {4003},
	})

	// Delete policy 4.
	err = s.DelPolicy(PolicyID(4))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		3:                 {4003, HostSelectorMode},
		5:                 {HostSelectorMode},
		6:                 {HostSelectorMode},
		uint64(AllPodsID): {4003},
	})

	// Delete policy 6.
	err = s.DelPolicy(PolicyID(6))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		3:                 {4003, HostSelectorMode},
		5:                 {HostSelectorMode},
		uint64(AllPodsID): {4003},
	})

	// Delete policy 5.
	err = s.DelPolicy(PolicyID(5))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		3:                 {4003, HostSelectorMode},
		uint64(AllPodsID): {4003},
	})

	// Delete pod3. cgid3 should be removed.
	err = s.DelPod(pod3)
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		3:                 {HostSelectorMode},
		uint64(AllPodsID): {},
	})

	// Delete policy 3. Nothing left.
	err = s.DelPolicy(PolicyID(3))
	require.NoError(t, err)
	requirePfmEqualTo(t, s.pfMap, map[uint64][]uint64{
		uint64(AllPodsID): {},
	})
}

// TestRegressionOnPodLabelsMutation tests a regression we had in the podMatches
// function. This function is mutating the Pod's label and was passed the actual
// cached labels pointer. Any other user of the cache that would DeepCopy the
// object, like a reconciler, would create a "fatal error: concurrent map
// iteration and map write". Run the test with:
//
//	go test ./pkg/policyfilter -run TestRegressionOnPodLabelsMutation -race
func TestRegressionOnPodLabelsMutation(t *testing.T) {
	// Create a fake state without BPF maps, note: such helper should
	// already exist so that it's easier to test this codebase.
	emptySelector := &slimv1.LabelSelector{}
	podSelector, err := labels.SelectorFromLabelSelector(emptySelector)
	require.NoError(t, err)
	containerSelector, err := labels.SelectorFromLabelSelector(emptySelector)
	require.NoError(t, err)

	log := logger.GetLogger().With("test", "race")
	st := &state{
		log:         log,
		DebugLogger: logger.NewDebugLogger(log, false),
		policies: []policy{
			{
				id:                PolicyID(1),
				namespace:         "", // Empty namespace matches all
				podSelector:       podSelector,
				containerSelector: containerSelector,
				polMap:            polMap{}, // Fake empty polMap
			},
		},
		pods:       []podInfo{},
		pfMap:      PfMap{}, // Fake empty PfMap
		cgidFinder: nil,
	}

	cachedPod := &v1.Pod{
		UID:       types.UID(uuid.New().String()),
		Name:      "test-pod",
		Namespace: "default",
		Labels: map[string]string{
			"app":  "myapp",
			"tier": "backend",
		},
		Spec: v1.PodSpec{
			Containers: []v1.Container{
				{Name: "test-container"},
			},
		},
	}

	var wg sync.WaitGroup
	start := make(chan struct{})

	// Goroutine 1: Simulates the event handler calling updatePodHandler(),
	// before the patch fix, this function is at some point calling
	// podMatches function which was mutating the Pods labels.
	wg.Go(func() {
		<-start
		for range 1000 {
			st.updatePodHandler(cachedPod)
		}
	})

	// Goroutine 2: Simulates a Reconciler doing DeepCopy on the same cached Pod
	wg.Go(func() {
		<-start
		for range 1000 {
			// DeepCopy reads cachedPod.Labels
			copyLabels := make(map[string]string, len(cachedPod.Labels))
			maps.Copy(copyLabels, cachedPod.Labels)
		}
	})

	close(start)
	wg.Wait()
}
