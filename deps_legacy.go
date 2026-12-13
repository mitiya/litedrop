//go:build !go1.24

package main

import (
	"context"
	"sync"

	"github.com/nbd-wtf/go-nostr"
	synnat "github.com/syncthing/syncthing/lib/nat"
)

var externalIPv4 = synnat.Device.GetExternalIPAddress

func supportsIPv4(synnat.Device) bool { return true }

// go-nostr v0.24 shares an unsynchronized relay map in SimplePool.
// Give each connection its own lifetime instead.
type legacyPool struct{}

func newNostrPool(context.Context) legacyPool { return legacyPool{} }

type legacyResult struct {
	RelayURL string
	Error    error
}

func (legacyPool) PublishMany(ctx context.Context, urls []string, ev nostr.Event) <-chan legacyResult {
	out := make(chan legacyResult, len(urls))
	var wg sync.WaitGroup
	for _, url := range urls {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			r, err := nostr.RelayConnect(ctx, url)
			if err == nil {
				defer r.Close()
				_, err = r.Publish(ctx, ev)
			}
			out <- legacyResult{url, err}
		}(url)
	}
	go func() { wg.Wait(); close(out) }()
	return out
}

func (legacyPool) SubscribeMany(ctx context.Context, urls []string, filter nostr.Filter) <-chan nostr.IncomingEvent {
	out := make(chan nostr.IncomingEvent)
	var wg sync.WaitGroup
	for _, url := range urls {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			r, err := nostr.RelayConnect(ctx, url)
			if err != nil {
				return
			}
			defer r.Close()
			sub, err := r.Subscribe(ctx, nostr.Filters{filter})
			if err != nil {
				return
			}
			for ev := range sub.Events {
				select {
				case out <- nostr.IncomingEvent{Event: ev, Relay: r}:
				case <-ctx.Done():
					return
				}
			}
		}(url)
	}
	go func() { wg.Wait(); close(out) }()
	return out
}

func (p legacyPool) QuerySingle(ctx context.Context, urls []string, filter nostr.Filter) *nostr.IncomingEvent {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	select {
	case ev, ok := <-p.SubscribeMany(ctx, urls, filter):
		if ok {
			return &ev
		}
	case <-ctx.Done():
	}
	return nil
}
