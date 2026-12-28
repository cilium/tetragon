// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package selectors

import (
	"errors"
	"fmt"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

// AppendMacrosSelectors expands, in place, the macros used by selectors with
// their definitions in macros. The expanded macros are consumed, i.e. removed
// from the selectors, so expanding the same selectors again does nothing.
func AppendMacrosSelectors(selectors []v1alpha1.KProbeSelector, macros map[string]v1alpha1.KProbeSelector) error {
	for i := range selectors {
		selector := &selectors[i]
		for _, macroName := range selector.Macros {
			if len(macros) == 0 {
				return fmt.Errorf("macro '%s' is used in selector, but no macros were defined in policy spec", macroName)
			}
			macro, ok := macros[macroName]
			if !ok {
				return fmt.Errorf("undefined macro '%s'", macroName)
			}
			if len(macro.Macros) > 0 {
				return errors.New("macro definition cannot use other macros")
			}
			if selector.Label == "" {
				selector.Label = macro.Label
			}

			var err error
			selector.MatchPIDs, err = useMacro(selector.MatchPIDs, macro.MatchPIDs)
			if err != nil {
				return err
			}

			selector.MatchArgs, err = useMacro(selector.MatchArgs, macro.MatchArgs)
			if err != nil {
				return err
			}

			selector.MatchCmdArgs, err = useMacro(selector.MatchCmdArgs, macro.MatchCmdArgs)
			if err != nil {
				return err
			}

			selector.MatchData, err = useMacro(selector.MatchData, macro.MatchData)
			if err != nil {
				return err
			}

			selector.MatchActions, err = useMacro(selector.MatchActions, macro.MatchActions)
			if err != nil {
				return err
			}

			selector.MatchReturnArgs, err = useMacro(selector.MatchReturnArgs, macro.MatchReturnArgs)
			if err != nil {
				return err
			}

			selector.MatchReturnActions, err = useMacro(selector.MatchReturnActions, macro.MatchReturnActions)
			if err != nil {
				return err
			}

			selector.MatchBinaries, err = useMacro(selector.MatchBinaries, macro.MatchBinaries)
			if err != nil {
				return err
			}

			selector.MatchParentBinaries, err = useMacro(selector.MatchParentBinaries, macro.MatchParentBinaries)
			if err != nil {
				return err
			}

			selector.MatchNamespaces, err = useMacro(selector.MatchNamespaces, macro.MatchNamespaces)
			if err != nil {
				return err
			}

			selector.MatchNamespaceChanges, err = useMacro(selector.MatchNamespaceChanges, macro.MatchNamespaceChanges)
			if err != nil {
				return err
			}

			selector.MatchCapabilities, err = useMacro(selector.MatchCapabilities, macro.MatchCapabilities)
			if err != nil {
				return err
			}

			selector.MatchCapabilityChanges, err = useMacro(selector.MatchCapabilityChanges, macro.MatchCapabilityChanges)
			if err != nil {
				return err
			}

			selector.MatchWorkloads, err = useMacroPtr(selector.MatchWorkloads, macro.MatchWorkloads)
			if err != nil {
				return err
			}

			selector.MatchUserCallers, err = useMacro(selector.MatchUserCallers, macro.MatchUserCallers)
			if err != nil {
				return err
			}

			selector.MatchStates, err = useMacro(selector.MatchStates, macro.MatchStates)
			if err != nil {
				return err
			}

			selector.MatchCEL, err = useMacroPtr(selector.MatchCEL, macro.MatchCEL)
			if err != nil {
				return err
			}
		}
		selector.Macros = nil
	}

	return nil
}

func useMacro[T any](filters []T, macrosFilters []T) ([]T, error) {
	if len(filters) > 0 && len(macrosFilters) > 0 {
		return nil, fmt.Errorf("%T: field is defined in multiple macros and/or policy selectors", filters[0])
	}
	return append(filters, macrosFilters...), nil
}

func useMacroPtr[T any](filter *T, macroFilter *T) (*T, error) {
	if filter != nil && macroFilter != nil {
		return nil, fmt.Errorf("%T: field is already defined in the policy selector or in another macro", filter)
	}
	if filter != nil {
		return filter, nil
	}
	return macroFilter, nil
}
