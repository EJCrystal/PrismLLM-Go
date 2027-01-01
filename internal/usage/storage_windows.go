package usage

import "golang.org/x/sys/windows"

func diskFree(path string) *uint64 {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	var available uint64
	if windows.GetDiskFreeSpaceEx(name, &available, nil, nil) != nil {
		return nil
	}
	return &available
}
