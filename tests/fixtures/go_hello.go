// Go pclntab fixture (tests/test_gopclntab.cpp): a few named functions, a method and a closure.
package main

import "os"

type counter struct{ n int }

//go:noinline
func (c *counter) add(v int) int {
	c.n += v
	return c.n
}

//go:noinline
func fib(n int) int {
	if n < 2 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func main() {
	c := &counter{}
	f := func(x int) int { return c.add(x * 2) }
	s := f(len(os.Args)) + fib(len(os.Args)+5)
	os.Exit(s & 1)
}
