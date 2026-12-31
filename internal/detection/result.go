package detection

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

// Result contains the model response and timing recorded by one probe.
type Result struct {
	Status                  int
	Latency                 int64
	Text, Reported, Failure string
	Usage                   protocol.Usage
}

// Parse decodes either a JSON response or a stream of upstream events.
func (result *Result) Parse(p, model string, raw []byte) {
	var object struct {
		Model, ModelVersion string
		Error               any
	}
	if json.Unmarshal(raw, &object) == nil {
		result.Reported = cmp.Or(object.Model, object.ModelVersion)
		translated, usage, err := protocol.Response(p, protocol.Chat, model, raw)
		result.Usage = usage
		if err != nil || object.Error != nil {
			result.Failure = "上游返回错误"
			return
		}
		var message struct {
			Choices []struct{ Message struct{ Content any } }
		}
		if json.Unmarshal(translated, &message) == nil && len(message.Choices) > 0 {
			switch content := message.Choices[0].Message.Content.(type) {
			case string:
				result.Text = content
			case []any:
				for _, piece := range content {
					item, _ := piece.(fields)
					text, _ := item["text"].(string)
					result.Text += text
				}
			}
		}
		return
	}
	var output strings.Builder
	usage, err := protocol.Stream(context.Background(), p, protocol.Chat, model, bytes.NewReader(raw), func(chunk []byte) error {
		for line := range bytes.Lines(chunk) {
			payload, ok := bytes.CutPrefix(line, []byte("data:"))
			if !ok {
				continue
			}
			var event struct {
				Model   string
				Choices []struct{ Delta struct{ Content string } }
			}
			if json.Unmarshal(payload, &event) == nil && len(event.Choices) > 0 {
				output.WriteString(event.Choices[0].Delta.Content)
				if p == protocol.Chat && event.Model != "" {
					result.Reported = event.Model
				}
			}
		}
		return nil
	})
	if p == protocol.Responses {
		for line := range bytes.Lines(raw) {
			payload, ok := bytes.CutPrefix(line, []byte("data:"))
			if !ok {
				continue
			}
			var event struct{ Response struct{ Model string } }
			if json.Unmarshal(payload, &event) == nil && event.Response.Model != "" {
				result.Reported = event.Response.Model
				break
			}
		}
	}
	result.Text, result.Usage = output.String(), usage
	if err != nil {
		result.Failure = "上游流中断或返回错误"
	}
}
