package handler

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"hboat/grpc/transfer/pool"
	pb "hboat/grpc/transfer/proto"
	storage "hboat/pkg/basic/mongo"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestCPPServiceReportsGRPCMongo(t *testing.T) {
	uri := os.Getenv("HADES_TEST_MONGO_URI")
	capturePath := os.Getenv("HADES_CPP_CAPTURE")
	if uri == "" || capturePath == "" {
		t.Skip("set HADES_CPP_CAPTURE and loopback HADES_TEST_MONGO_URI")
	}
	endpoint, err := url.Parse(uri)
	if err != nil || endpoint.Scheme != "mongodb" || endpoint.User != nil ||
		(endpoint.Hostname() != "127.0.0.1" && endpoint.Hostname() != "localhost" && endpoint.Hostname() != "::1") {
		t.Fatal("test MongoDB must use loopback without credentials")
	}
	input, err := os.Open(capturePath)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	var records []*pb.Record
	counts := make(map[int32]int)
	for {
		var size uint32
		if err := binary.Read(input, binary.LittleEndian, &size); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if size == 0 || size > 1024*1024 {
			t.Fatal("invalid captured frame length")
		}
		wire := make([]byte, size)
		if _, err := io.ReadFull(input, wire); err != nil {
			t.Fatal(err)
		}
		record := new(pb.Record)
		if err := record.Unmarshal(wire); err != nil {
			t.Fatal(err)
		}
		if (record.DataType >= 200 && record.DataType <= 210) || (record.DataType >= 300 && record.DataType <= 305) {
			records = append(records, record)
			counts[record.DataType]++
		}
	}
	for _, dataType := range []int32{200, 202, 203, 207, 208, 209, 210} {
		if counts[dataType] == 0 {
			t.Fatalf("capture lacks type %d", dataType)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri).SetServerSelectionTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatal(err)
	}
	database := client.Database(fmt.Sprintf("hades_cpp_test_%d", time.Now().UnixNano()))
	previous := storage.MongoProxyImpl
	storage.MongoProxyImpl = &storage.MongoProxy{
		StatusC: database.Collection("agent"), WindowsC: database.Collection("windows_event"), TaskAckC: database.Collection("task_ack"),
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if err := database.Drop(cleanup); err != nil {
			t.Error(err)
		}
		if err := client.Disconnect(cleanup); err != nil {
			t.Error(err)
		}
		storage.MongoProxyImpl = previous
	}()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterTransferServer(server, &TransferHandler{})
	go server.Serve(listener)
	defer server.Stop()
	connection, err := grpc.DialContext(ctx, listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	stream, err := pb.NewTransferClient(connection).Transfer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const agentID = "cpp-local-chain-test"
	for start := 0; start < len(records); start += 64 {
		end := start + 64
		if end > len(records) {
			end = len(records)
		}
		if err := stream.Send(&pb.RawData{AgentID: agentID, Hostname: "local-test", Data: records[start:end]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != io.EOF {
		t.Fatalf("transfer rejected captured reports: %v", err)
	}
	for pool.GlobalGRPCPool.Count() != 0 && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	for dataType, expected := range counts {
		actual, err := storage.MongoProxyImpl.WindowsC.CountDocuments(ctx, bson.M{"agent_id": agentID, "data_type": dataType})
		if err != nil || actual != int64(expected) {
			t.Fatalf("type %d: stored %d of %d: %v", dataType, actual, expected, err)
		}
	}
	type event struct {
		DataType  int32             `bson:"data_type"`
		Timestamp int64             `bson:"timestamp"`
		Fields    map[string]string `bson:"fields"`
	}
	digests := make(map[[32]byte]int)
	for _, record := range records {
		var expected map[string]string
		if err := json.Unmarshal([]byte(record.Body.Fields["udata"]), &expected); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(event{record.DataType, record.Timestamp, expected})
		if err != nil {
			t.Fatal(err)
		}
		digests[sha256.Sum256(encoded)]++
	}
	cursor, err := storage.MongoProxyImpl.WindowsC.Find(ctx, bson.M{"agent_id": agentID})
	if err != nil {
		t.Fatal(err)
	}
	defer cursor.Close(ctx)
	for cursor.Next(ctx) {
		var stored event
		if err := cursor.Decode(&stored); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(encoded)
		if digests[digest] == 0 {
			t.Fatalf("stored type %d fields or timestamp differ", stored.DataType)
		}
		digests[digest]--
	}
	if err := cursor.Err(); err != nil {
		t.Fatal(err)
	}
	for _, remaining := range digests {
		if remaining != 0 {
			t.Fatal("captured record missing from database")
		}
	}
	t.Logf("verified %d captured C++ records, %d types through production gRPC handler and MongoDB", len(records), len(counts))
}
