package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/whatap/agentkubenetwork/internal/hostaddr"
	"github.com/whatap/agentkubenetwork/internal/podidentity"
)

// A changed interface address goes unnoticed for at most this long. Until
// then a new address attributes nothing; it never attributes to another Pod.
const routerAddressRefresh = 30 * time.Second

// startHostAddresses reads this network namespace, which is the node's only
// when the agent runs with hostNetwork. Tests replace it.
var startHostAddresses = func(ctx context.Context) (podidentity.LocalAddresses, func(), error) {
	addresses, stop, err := hostaddr.Start(ctx, routerAddressRefresh)
	if err != nil {
		return nil, nil, err
	}
	return addresses, stop, nil
}

// Same contract as the topology settings: an explicit flag wins, and an
// invalid value is rejected without echoing it.
func applyRouterObserverEnvironment(flags *flag.FlagSet) error {
	const flagName, envName = "attribute-router-observer", "WHATAP_ATTRIBUTE_ROUTER_OBSERVER"
	explicit := false
	flags.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == flagName })
	value, present := os.LookupEnv(envName)
	if explicit || !present {
		return nil
	}
	if err := flags.Set(flagName, value); err != nil {
		return fmt.Errorf("invalid %s; use the format required by -%s", envName, flagName)
	}
	return nil
}
