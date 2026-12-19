package contextargs

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetaInputMarshalAndUnmarshalString(t *testing.T) {
	input := NewMetaInput()
	input.Input = "https://example.com"
	input.CustomIP = "192.0.2.10"

	encoded, err := input.MarshalString()
	require.NoError(t, err)
	require.Equal(t, "{\"input\":\"https://example.com\",\"customIP\":\"192.0.2.10\"}\n", encoded)

	decoded := NewMetaInput()
	require.NoError(t, decoded.Unmarshal(encoded))
	require.Equal(t, input.Input, decoded.Input)
	require.Equal(t, input.CustomIP, decoded.CustomIP)
}

func TestMetaInputAddressDefaultPort(t *testing.T) {
	tests := []struct {
		input    string
		customIP string
		want     string
	}{
		{input: "192.0.2.10", want: "192.0.2.10:443"},
		{input: "example.com", want: "example.com:443"},
		{input: "example.com", customIP: "192.0.2.10", want: "192.0.2.10:443"},
		{input: "[2001:db8::1]", want: "[2001:db8::1]:443"},
		{input: "http://192.0.2.10", want: "192.0.2.10:80"},
		{input: "https://192.0.2.10", want: "192.0.2.10:443"},
		{input: "192.0.2.10:8080", want: "192.0.2.10:8080"},
		{input: "192.0.2.10:80", want: "192.0.2.10:80"},
		{input: "http://192.0.2.10:8080", want: "192.0.2.10:8080"},
	}

	for _, tt := range tests {
		t.Run(tt.input+tt.customIP, func(t *testing.T) {
			input := NewMetaInput()
			input.Input = tt.input
			input.CustomIP = tt.customIP
			require.Equal(t, tt.want, input.Address())
		})
	}
}
