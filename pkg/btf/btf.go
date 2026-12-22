// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package btf

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"

	api "github.com/cilium/tetragon/pkg/api/tracingapi"
	"github.com/cilium/tetragon/pkg/defaults"
	"github.com/cilium/tetragon/pkg/kernels"
	"github.com/cilium/tetragon/pkg/ksyms"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/option"
)

var (
	btfFile string
)

func btfFileExists(file string) error {
	_, err := os.Stat(file)
	return err
}

func observerFindBTF(lib, btf string) (string, error) {
	if btf == "" {
		// Alternative to auto-discovery and/or command line argument we
		// can also set via environment variable.
		tetragonBTFEnv := os.Getenv("TETRAGON_BTF")
		if tetragonBTFEnv != "" {
			if _, err := os.Stat(tetragonBTFEnv); err != nil {
				return btf, err
			}
			return tetragonBTFEnv, nil
		}

		_, kernelVersion, err := kernels.GetKernelVersion(option.Config.KernelVersion, option.Config.ProcFS)
		if err != nil {
			return btf, err
		}

		// Preference of BTF files, first search for kernel exposed BTF, then
		// check for vmlinux- hubble metadata, and finally if all those are missing
		// search the lib directory for a btf file.
		if _, err := os.Stat(defaults.DefaultBTFFile); err == nil {
			logger.GetLogger().Info("BTF discovery: default kernel btf file found", "btf-file", defaults.DefaultBTFFile)
			return defaults.DefaultBTFFile, nil
		}
		logger.GetLogger().Info("BTF discovery: default kernel btf file does not exist", "btf-file", defaults.DefaultBTFFile)

		runFile := path.Join(lib, "metadata", "vmlinux-"+kernelVersion)
		if _, err := os.Stat(runFile); err == nil {
			logger.GetLogger().Info("BTF discovery: candidate btf file found", "btf-file", runFile)
			return runFile, nil
		}
		logger.GetLogger().Info("BTF discovery: candidate btf file does not exist", "btf-file", runFile)

		runFile = path.Join(lib, "btf")
		if _, err := os.Stat(runFile); err == nil {
			logger.GetLogger().Info("BTF discovery: candidate btf file found", "btf-file", runFile)
			return runFile, nil
		}
		logger.GetLogger().Info("BTF discovery: candidate btf file does not exist", "btf-file", runFile)

		return btf, fmt.Errorf("kernel version %q BTF search failed kernel is not included in supported list. Please check Tetragon requirements documentation, then use --btf option to specify BTF path and/or '--kernel' to specify kernel version", kernelVersion)
	}
	if err := btfFileExists(btf); err != nil {
		return btf, fmt.Errorf("user specified BTF does not exist: %w", err)
	}
	logger.GetLogger().Info("BTF file: user specified btf file found", "btf-file", btf)
	return btf, nil
}

type Spec = btf.Spec

func NewBTF() (*btf.Spec, error) {
	return btf.LoadSpec(btfFile)
}

func InitCachedBTF(lib, btf string) error {
	var err error

	// Find BTF metdaata and populate btf opaqu object
	btfFile, err = observerFindBTF(lib, btf)
	if err != nil {
		return fmt.Errorf("tetragon, aborting kernel autodiscovery failed: %w", err)
	}
	return err
}

func GetCachedBTFFile() string {
	return btfFile
}

func FindBTFStruct(name string) (*btf.Struct, error) {
	spec, err := NewBTF()
	if err != nil {
		return nil, err
	}
	return findBTFStructInSpec(spec, name)
}

func FindBTFStructInModule(name, module string) (*btf.Struct, error) {
	spec, err := btf.LoadKernelModuleSpec(module)
	if err != nil {
		return nil, err
	}
	return findBTFStructInSpec(spec, name)
}

func FindBTFStructInHookModule(hook, name string) (*btf.Struct, string, error) {
	ks, err := ksyms.KernelSymbols()
	if err != nil {
		return nil, "", err
	}

	kmod, err := ks.GetKmod(hook)
	if err != nil {
		return nil, "", err
	}

	st, err := FindBTFStructInModule(name, kmod)
	return st, kmod, err
}

func findBTFStructInSpec(spec *btf.Spec, name string) (*btf.Struct, error) {
	var ty *btf.Struct

	err := firstTypeByName(spec, name, &ty)
	return ty, err
}

// firstStructTypeByName mimics spec.TypeByName(), but returns first match found.
func firstTypeByName(spec *btf.Spec, name string, typ any) error {
	typeInterface := reflect.TypeFor[btf.Type]()

	// typ may be **T or *Type
	typValue := reflect.ValueOf(typ)
	if typValue.Kind() != reflect.Pointer {
		return fmt.Errorf("%T is not a pointer", typ)
	}

	typPtr := typValue.Elem()
	if !typPtr.CanSet() {
		return fmt.Errorf("%T cannot be set", typ)
	}

	wanted := typPtr.Type()
	if wanted == typeInterface {
		// This is *Type. Unwrap the value's type.
		wanted = typPtr.Elem().Type()
	}

	if !wanted.AssignableTo(typeInterface) {
		return fmt.Errorf("%T does not satisfy Type interface", typ)
	}

	types, err := spec.AnyTypesByName(name)
	if err != nil {
		return err
	}

	for _, typ := range types {
		if reflect.TypeOf(typ) != wanted {
			continue
		}
		typPtr.Set(reflect.ValueOf(typ))
		return nil
	}
	return btf.ErrNotFound
}

func FindBTFFuncParamFromHook(hook string, argIndex int) (*btf.FuncParam, error) {
	// If the hook is part of a kernel module, load its BTF file
	if ks, err := ksyms.KernelSymbols(); err == nil {
		if kmod, err := ks.GetKmod(hook); err == nil {
			spec, err := btf.LoadKernelModuleSpec(kmod)
			if err != nil {
				return nil, err
			}
			return findBTFFuncParamFromHookWithSpec(spec, hook, argIndex)
		}
	}
	// In case of failure, default to kernel BTF
	spec, err := NewBTF()
	if err != nil {
		return nil, err
	}
	return findBTFFuncParamFromHookWithSpec(spec, hook, argIndex)
}

func findBTFFuncParamFromHookWithSpec(spec *btf.Spec, hook string, argIndex int) (*btf.FuncParam, error) {
	var hookFn *btf.Func

	if err := spec.TypeByName(hook, &hookFn); err != nil {
		if strings.HasPrefix(hook, "bpf_lsm_") {
			return nil, fmt.Errorf("failed to find BTF type for hook %q: %w."+
				"Please check if the hook exists or if your kernel supports BTF for lsm hooks."+
				"As an alternative, consider switching to kprobes. ", hook, err)
		}
		return nil, fmt.Errorf("failed to find BTF type for hook %q: %w", hook, err)
	}

	btfHookProto, isBTFFuncProto := hookFn.Type.(*btf.FuncProto)
	if !isBTFFuncProto {
		return nil, fmt.Errorf("hook %q has no BTF type FuncProto", hook)
	}
	paramLen := len(btfHookProto.Params)
	if argIndex > paramLen-1 {
		parameter := "parameter"
		if paramLen > 1 {
			parameter += "s"
		}
		return nil, fmt.Errorf("index %d is out of range. The hook only have %d %q", argIndex, paramLen, parameter)
	}
	return &btfHookProto.Params[argIndex], nil
}

func ResolveNestedTypes(ty btf.Type) btf.Type {
	switch t := ty.(type) {
	case *btf.Restrict:
		return ResolveNestedTypes(t.Type)
	case *btf.Volatile:
		return ResolveNestedTypes(t.Type)
	case *btf.Const:
		return ResolveNestedTypes(t.Type)
	case *btf.Typedef:
		return ResolveNestedTypes(t.Type)
	case *btf.TypeTag:
		return ResolveNestedTypes(t.Type)
	}
	return ty
}

func parseArrayIdxStr(s string) (uint32, error) {
	re := regexp.MustCompile(`^\[(\d+)\]$`)

	matches := re.FindStringSubmatch(s)
	if len(matches) < 2 {
		return 0, fmt.Errorf("invalid format %q (must be: \"[value]\")", s)
	}

	n, err := strconv.Atoi(matches[1])
	if err != nil {
		return 0, fmt.Errorf("invalid value %q: %w", matches[1], err)
	}

	if n < 0 || n > math.MaxUint32 {
		return 0, fmt.Errorf("value %d out of range for uint32", n)
	}

	return uint32(n), nil
}

type btfResolver struct {
	btfArgs    *[api.MaxBTFArgDepth]api.ConfigBTFArg
	pathToFind []string
}

// ResolveBTFPath function recursively search in a btf structure in order to
// found a specific path until it reach the target or fail.
//
// The function also search in embedded anonymous structures or unions to cover as
// much use cases as possible. For instance, mm_struct have 2 fields, anonymous
// struct and another type. But you are still able to look into the anonymous
// struct by specifying a path like "mm.pgd.pgd".
//
// @btfArgs: dest array for storing btf informations to reach the target on the
// bpf side.
// @currentType: The current type being proccessed, starts with root type. A
// pointer root is the value itself, so the path starts at its target.
// @pathToFind: The string representation of the path to reach in the
// structures.
//
// Return: The last type found matching the path, or error.
func ResolveBTFPath(
	btfArgs *[api.MaxBTFArgDepth]api.ConfigBTFArg,
	currentType btf.Type,
	pathToFind []string,
) (*btf.Type, error) {
	if len(pathToFind) == 0 {
		return nil, errors.New("empty BTF resolve path")
	}

	resolver := btfResolver{
		btfArgs: btfArgs,
		// resolve removes casts and inserts implicit [0] indexes in
		// place, so work on a copy.
		pathToFind: slices.Clone(pathToFind),
	}
	return resolver.resolve(currentType, 0)
}

func (r *btfResolver) resolve(
	currentType btf.Type,
	i int,
) (*btf.Type, error) {
	currentType = ResolveNestedTypes(currentType)
	castType, isCast, err := ParseBTFTypeCast(r.pathToFind[i])
	if err != nil {
		return nil, err
	}
	if isCast {
		// The cast takes no BTFArg slot, so drop it to keep the path
		// index aligned with btfArgs.
		r.pathToFind = slices.Delete(r.pathToFind, i, i+1)
		if i == 0 {
			// A leading cast reinterprets the value itself, e.g. a
			// register or an argument, which only makes sense if
			// the path then reads through it.
			if _, ok := ResolveNestedTypes(castType).(*btf.Pointer); !ok {
				return nil, errors.New("a cast at the start of a resolve path must be to a pointer type")
			}
			if len(r.pathToFind) == 0 {
				return nil, errors.New("a cast at the start of a resolve path must be followed by a field or an index")
			}
		}
		if i == len(r.pathToFind) {
			castType = ResolveNestedTypes(castType)
			switch t := castType.(type) {
			case *btf.Pointer:
				r.btfArgs[i-1].IsPointer = uint16(1)
				castType = t.Target
			case *btf.Int, *btf.Enum:
				r.btfArgs[i-1].IsPointer = uint16(1)
			}
			return &castType, nil
		}
		return r.resolve(castType, i)
	}
	switch t := currentType.(type) {
	case *btf.Struct:
		return r.processMembers(currentType, t.Members, i)
	case *btf.Union:
		return r.processMembers(currentType, t.Members, i)
	case *btf.Pointer:
		if i > 0 {
			// To avoid adding an extra BTFArg entry only for doing this
			// dereferencing, we mark the previous element as pointer.
			r.btfArgs[i-1].IsPointer = uint16(1)
		}
		if _, ok := ResolveNestedTypes(t.Target).(*btf.Pointer); ok && !strings.HasPrefix(r.pathToFind[i], "[") {
			// The dereference above only reaches the next pointer,
			// and reading through that one needs its own BTFArg
			// slot. Resolve it as if the path had an explicit [0]
			// index here.
			r.pathToFind = slices.Insert(r.pathToFind, i, "[0]")
			if depth := PathDepth(r.pathToFind); depth > api.MaxBTFArgDepth {
				return nil, fmt.Errorf("dereferencing nested pointers needs a depth of %d, the maximum depth allowed is %d", depth, api.MaxBTFArgDepth)
			}
		}
		if idx, err := parseArrayIdxStr(r.pathToFind[i]); err == nil {
			return r.processArray(t.Target, i, idx)
		}
		return r.resolve(t.Target, i)
	case *btf.Array:
		idx, err := parseArrayIdxStr(r.pathToFind[i])
		if err != nil {
			return nil, fmt.Errorf("fail parsing array index : %w", err)
		}
		// BTF encodes flexible array members with nr_elems=0, so there is
		// no static upper bound to enforce for those arrays.
		if t.Nelems != 0 && idx >= t.Nelems {
			return nil, fmt.Errorf("array index out of bound. Nelems=%d, got=%d", t.Nelems, idx)
		}
		return r.processArray(t.Type, i, idx)
	default:
		ty := currentType.TypeName()
		if len(ty) == 0 {
			ty = reflect.TypeOf(currentType).String()
		}
		currentPath := r.pathToFind[i]
		if i > 0 {
			currentPath = r.pathToFind[i-1]
		}
		return nil, fmt.Errorf("unexpected type : %q has type %q", currentPath, ty)
	}
}

type resolveError struct {
	idx int
	str string
}

func (e *resolveError) Error() string {
	return e.str
}

func (r *btfResolver) processMembers(
	currentType btf.Type,
	members []btf.Member,
	i int,
) (*btf.Type, error) {
	var lastError *resolveError
	for _, member := range members {
		if len(member.Name) == 0 { // anonymous struct/union, fallthrough
			lastTy, err := r.resolve(member.Type, i)
			if err != nil {
				// Propagate the deepest error for both resolve and non-resolve error.
				if err2, ok := errors.AsType[*resolveError](err); ok {
					if lastError == nil || lastError.idx < err2.idx {
						lastError = err2
					}
				} else if lastError == nil || lastError.idx <= i {
					lastError = &resolveError{i, err.Error()}
				}
				continue
			}
			r.btfArgs[i].Offset += member.Offset.Bytes()
			return lastTy, nil
		}
		if member.Name != r.pathToFind[i] {
			continue
		}
		r.btfArgs[i].Offset = member.Offset.Bytes()
		r.btfArgs[i].IsInitialized = uint16(1)
		if i < len(r.pathToFind)-1 && i < api.MaxBTFArgDepth {
			return r.resolve(member.Type, i+1)
		}
		memberType := ResolveNestedTypes(member.Type)
		switch t := memberType.(type) {
		case *btf.Pointer:
			r.btfArgs[i].IsPointer = uint16(1)
			memberType = t.Target
		case *btf.Int, *btf.Enum:
			r.btfArgs[i].IsPointer = uint16(1)
		}
		return &memberType, nil
	}
	if lastError != nil {
		return nil, lastError
	}
	return nil, &resolveError{i, fmt.Sprintf(
		"attribute %q not found in structure %q",
		r.pathToFind[i],
		currentType.TypeName(),
	)}
}

func (r *btfResolver) processArray(
	targetType btf.Type,
	i int,
	idx uint32,
) (*btf.Type, error) {
	targetType = ResolveNestedTypes(targetType)
	size, err := btf.Sizeof(targetType)
	if err != nil {
		return nil, fmt.Errorf("index %q: %w", r.pathToFind[i], err)
	}
	offset := uint64(size) * uint64(idx)
	if offset > math.MaxUint32 {
		return nil, fmt.Errorf("index %q: offset %d does not fit in 32 bits", r.pathToFind[i], offset)
	}
	r.btfArgs[i].IsInitialized = uint16(1)
	r.btfArgs[i].Offset = uint32(offset)
	if len(r.pathToFind) > i+1 {
		return r.resolve(targetType, i+1)
	}
	switch t := targetType.(type) {
	case *btf.Pointer:
		r.btfArgs[i].IsPointer = uint16(1)
		targetType = t.Target
	case *btf.Int, *btf.Enum:
		r.btfArgs[i].IsPointer = uint16(1)
	}
	return &targetType, nil
}

// PathDepth returns the number of resolve path elements that take a BTFArg
// slot. Casts are resolved at load time and take none.
func PathDepth(path []string) int {
	depth := 0
	for _, step := range path {
		if !IsBTFTypeCast(step) {
			depth++
		}
	}
	return depth
}

// IsBTFTypeCast reports whether pathElem should be parsed as a cast.
// Note that this doesn't mean that it is a valid cast element.
func IsBTFTypeCast(pathElem string) bool {
	return strings.HasPrefix(pathElem, "as(")
}

// ParseBTFTypeCast parses an "as(type)" resolve path element and returns the
// type it casts to. It reports false if pathElem is not a cast. The other
// return values are only meaningful if the error is nil.
func ParseBTFTypeCast(pathElem string) (btf.Type, bool, error) {
	body, isCast := strings.CutPrefix(pathElem, "as(")
	if !isCast {
		if strings.ContainsAny(pathElem, "()") {
			return nil, false, fmt.Errorf("invalid BTF type cast %q (must be: \"as(type)\")", pathElem)
		}
		return nil, false, nil
	}
	typeExpr, closed := strings.CutSuffix(body, ")")
	if !closed {
		return nil, false, fmt.Errorf("invalid BTF type cast %q (must be: \"as(type)\")", pathElem)
	}

	typeExpr = strings.TrimSpace(typeExpr)
	if typeExpr == "" {
		return nil, false, errors.New("empty BTF type cast")
	}

	ty, err := ParseBTFType(typeExpr)
	if err != nil {
		return nil, false, err
	}
	return ty, true, nil
}
