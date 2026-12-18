package admin

import "net"

func defaultNetwork() network {
	return network{lookup: (&net.Resolver{StrictErrors: true}).LookupNetIP, dial: (&net.Dialer{}).DialContext}
}
