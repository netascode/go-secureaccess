[![Tests](https://github.com/netascode/go-secureaccess/actions/workflows/test.yml/badge.svg)](https://github.com/netascode/go-secureaccess/actions/workflows/test.yml)

# go-secureaccess

`go-secureaccess` is a Go client library for Cisco Secure Access

## Getting Started

### Installing

To start using `go-secureaccess`, install Go and `go get`:

`$ go get -u github.com/netascode/go-secureaccess`

### Basic Usage

#### Retrieving information

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/netascode/go-secureaccess"
)

func main() {
	client, err := secureaccess.NewClient("https://api.sse.cisco.com", "apiKey", "apiKeySecret")
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	res, err := client.Get(ctx, "/policies/v2/objects/networkObjects")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.Get("results.0.name").String())
}
```

## Limitations

- Rate limits are tracked per route. Budgets that several routes share (for example DLP rules or reports) are not modelled, so requests to such routes can still receive HTTP 429. The client retries these, waiting for the `Retry-After` delay when the response sets one.

## Documentation

See the [documentation](https://godoc.org/github.com/netascode/go-secureaccess) for more details.
