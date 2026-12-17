package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"os"
	"time"

	"github.com/osquery/osquery-go"
)

const (
	ExitString = "exit"
)

type Query struct {
	SQL string `json:"query"`
}

type Result struct {
	Data interface{} `json:"data"`
}

var (
	socket = flag.String("socket", "", "Path to the extensions UNIX domain socket")
)

var logger *log.Logger

func main() {
	f, err := os.OpenFile("/tmp/osquery_extension.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.Println(err)
	}
	defer f.Close()

	logger = log.New(f, "osquery.json_extension", log.LstdFlags)
	logger.Printf("extension started pid=%d", os.Getpid())

	flag.Parse()
	if *socket == "" {
		logger.Fatalln("Missing required --socket argument")
	}

	for {
		query, err := decodeQuery()
		if err != nil {
			if err == io.EOF {
				logger.Println("client has disconnected")
				break
			}
			logger.Fatalf("Error decoding JSON: %v\n", err)
		}

		logger.Printf("received query: %v", query)

		if query.SQL == ExitString {
			logger.Println("Exit command received, terminating...")
			break
		}
		client, err := osquery.NewClient(*socket, 60*time.Second)
		if err != nil {
			logger.Fatalf("Error connecting to osquery: %v", err)
		}

		resp, err := client.Query(query.SQL)
		client.Close()

		if err != nil {
			logger.Fatalf("Error communicating with osqueryi: %v", err)
		}
		if resp.Status.Code != 0 {
			logger.Printf("osqueryi returned error: %s", resp.Status.Message)
		}

		err = parseAndSendResult(resp.Response)
		if err != nil {
			logger.Fatalf("Error parsing and sending result: %v\n", err)
		}
	}
}

func decodeQuery() (*Query, error) {
	decoder := json.NewDecoder(os.Stdin)
	query := &Query{}
	err := decoder.Decode(query)

	return query, err
}

func parseAndSendResult(respData interface{}) error {
	// Create Result with JSON data
	result := &Result{
		Data: respData,
	}

	// Send Result as JSON
	return json.NewEncoder(os.Stdout).Encode(result)
}
