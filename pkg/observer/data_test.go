// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package observer

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/api"
	"github.com/cilium/tetragon/pkg/api/dataapi"
	"github.com/cilium/tetragon/pkg/api/ops"
	"github.com/cilium/tetragon/pkg/api/processapi"
)

// encodeDataHeader builds a MSG_OP_DATA record header with the given
// declared size and no implicit payload.
func encodeDataHeader(t *testing.T, id dataapi.DataEventId, size uint32) []byte {
	t.Helper()
	var buf bytes.Buffer
	hdr := dataapi.MsgData{
		Common: processapi.MsgCommon{Op: uint8(ops.MSG_OP_DATA), Size: size},
		Id:     id,
	}
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &hdr))
	return buf.Bytes()
}

// badCount reads the DataEventBad counter so tests can assert that
// rejections are counted.
func badCount() float64 {
	return testutil.ToFloat64(DataEventStats.WithLabelValues(DataEventTypeStrings[DataEventBad]))
}

func TestHandleData_SizeValidation(t *testing.T) {
	tests := []struct {
		name    string
		size    uint32
		payload []byte
		healthy bool
	}{
		{name: "short size rejected and counted", size: 10},
		{name: "zero length rejected and counted", size: 32},
		{name: "oversize rejected and counted", size: 32 + 4096},
		{name: "healthy accepted", size: 32 + 4, payload: []byte{1, 2, 3, 4}, healthy: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previousCache := dataCache
			t.Cleanup(func() { dataCache = previousCache })
			require.NoError(t, InitDataCache(1024))

			id := dataapi.DataEventId{Pid: 1234, Time: 5678}
			raw := append(encodeDataHeader(t, id, tt.size), tt.payload...)
			before := badCount()
			events, err := HandleData(api.NewBPFReader(raw))
			if tt.healthy {
				require.NoError(t, err)
				assert.Empty(t, events)
				payload, err := DataGet(dataapi.DataEventDesc{Id: id, Size: uint32(len(tt.payload))})
				require.NoError(t, err)
				assert.Equal(t, tt.payload, payload)
				assert.InDelta(t, before, badCount(), 1e-9)
				return
			}

			require.ErrorContains(t, err, "failed to add data msg")
			assert.InDelta(t, before+1, badCount(), 1e-9)
			assert.False(t, dataCache.cache.Contains(id), "rejected record was cached")
		})
	}
}
