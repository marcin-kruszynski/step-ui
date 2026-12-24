//go:build !linux

package db

import "errors"

func (d *Database) WorkLock(repair bool) (func(), error) {
	if repair {
		return nil, errors.New("repair requires Linux directory locking")
	}
	return func() {}, nil
}
