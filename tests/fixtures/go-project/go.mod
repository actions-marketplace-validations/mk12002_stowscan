// INERT test fixture for Stowscan (Go). Go has no install hooks, so this
// fixture exercises typosquat + confusion + go.sum integrity only.
module github.com/example-fixture/app

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	github.com/gin-gonig/gin v1.9.1
	github.com/sirupsen/logrus v1.9.3
)
