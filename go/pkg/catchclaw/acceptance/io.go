package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// jsonUnmarshal decodes canonical JSON bytes into a target value.
func jsonUnmarshal(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing content after JSON document")
		}
		return err
	}
	return nil
}
