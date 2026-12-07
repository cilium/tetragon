// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package sensors

import (
	"context"
	"errors"
)

func (m *Manager) AddUpatch(context.Context, string, []byte) error {
	return errors.ErrUnsupported
}
