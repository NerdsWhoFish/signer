//go:build !darwin && !linux

package workstation

import (
	"context"
	"errors"
)

func (c *Client) Serve(context.Context, string, string) error {
	return errors.New("workstation sockets require macOS or Linux")
}
