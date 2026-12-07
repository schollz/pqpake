package pqpake_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"

	"github.com/schollz/pqpake"
	"log"
)

// ExampleSuite_Start runs both peers locally to illustrate the message flow.
// In an application, only the messages and confirmation tags cross the wire.
func ExampleSuite_Start() {
	suite := pqpake.CPaceOQUAKEP384MLKEM1024
	context, err := pqpake.EncodePublicContext([]byte("unique-session-id"), []byte("receiver"), []byte("sender"))
	if err != nil {
		log.Fatal(err)
	}
	password := []byte("four temporary shared words")
	initiator, msg1, err := suite.Start(password, context, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer initiator.Destroy()
	responder, msg2, err := suite.Respond(password, context, nil, msg1)
	if err != nil {
		log.Fatal(err)
	}
	defer responder.Destroy()
	a, msg3, err := initiator.Finish(msg2)
	if err != nil {
		log.Fatal(err)
	}
	b, err := responder.Finish(msg3)
	if err != nil {
		log.Fatal(err)
	}
	// Each peer derives both role-specific confirmation tags from its OWN
	// provisional key. Exchange the tags and check both before releasing data.
	// This is application confirmation, not another message in the draft PAKE.
	confirmation := func(r pqpake.Result, role string) []byte {
		derive := hmac.New(sha256.New, r.Key[:])
		derive.Write([]byte("example/pqpake/final-confirmation/" + role))
		derive.Write(r.TranscriptHash[:])
		key := derive.Sum(nil)
		mac := hmac.New(sha256.New, key)
		mac.Write(r.TranscriptHash[:])
		return mac.Sum(nil)
	}
	initiatorTag := confirmation(a, "initiator")
	responderTag := confirmation(b, "responder")
	initiatorAccepted := hmac.Equal(responderTag, confirmation(a, "responder"))
	responderAccepted := hmac.Equal(initiatorTag, confirmation(b, "initiator"))
	fmt.Println(len(msg1), len(msg2), len(msg3))
	fmt.Println("mutually confirmed:", initiatorAccepted && responderAccepted)
	// Derive separate traffic keys only after the checks succeed.
	// Output:
	// 99 1759 1600
	// mutually confirmed: true
}
