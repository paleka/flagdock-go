package flagdock_test

import (
	"context"
	"fmt"
	"os"

	"flagdock.com/go/flagdock"
	"github.com/open-feature/go-sdk/openfeature"
)

func Example() {
	provider, err := flagdock.NewProvider(flagdock.Options{Key: os.Getenv("FLAGDOCK_KEY"), AppName: "checkout-api"})
	if err != nil {
		fmt.Println(err)
		return
	}
	_ = openfeature.SetProviderAndWait(provider)
	defer openfeature.Shutdown()

	flags := openfeature.NewDefaultClient()
	person := openfeature.NewEvaluationContext("user-42", map[string]any{"plan": "pro"})
	if on, _ := flags.BooleanValue(context.Background(), "new-checkout", false, person); on {
		fmt.Println("new checkout")
	}
}
