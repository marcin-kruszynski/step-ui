//go:build !linux

package main

import "fmt"
import "os"

// Native development only. The installation image always uses Linux.
func lockInventory(string) (func(), error) { return func() {}, nil }

func lockExisting(string) (func(), error) { return nil, fmt.Errorf("use the Linux installation image") }

func inventoryAccess(string) error { return fmt.Errorf("use the Linux installation image") }

func canCreate(string) bool { return false }

func ownership(os.FileInfo) string                      { return "" }
func holdSource(string) (func(), error)                 { return nil, fmt.Errorf("use the Linux installation image") }
func readOnly(string) bool                              { return false }
func freezeSource(string) (func() error, func(), error) { return nil, nil, fmt.Errorf("use Linux") }
func lockFolder(string) (func(), error)                 { return nil, fmt.Errorf("use Linux") }
