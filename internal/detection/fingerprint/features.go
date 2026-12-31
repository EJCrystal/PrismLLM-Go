package fingerprint

import (
	"math"
	"math/bits"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const vocabulary = 355

var integer = regexp.MustCompile(`-?\d+`)

// Retain the longest uninterrupted run. Letters distinguish independent lists,
// while out-of-range numbers contribute only to the diagnostic count.
func parseNumbers(text string) ([]int, int) {
	var longest, run []int
	previous, outside := 0, 0
	for _, match := range integer.FindAllStringIndex(text, -1) {
		if strings.IndexFunc(text[previous:match[0]], unicode.IsLetter) >= 0 {
			if len(run) > len(longest) {
				longest = run
			}
			run = nil
		}
		value, err := strconv.Atoi(text[match[0]:match[1]])
		if err != nil || value < 1 || value > vocabulary {
			outside++
		} else {
			run = append(run, value)
		}
		previous = match[1]
	}
	if len(run) > len(longest) {
		longest = run
	}
	return longest, outside
}

type vector []float64
type matrix []vector

func (v vector) mean() float64 {
	sum := 0.0
	for _, value := range v {
		sum += value
	}
	return sum / float64(len(v))
}
func (v vector) median() float64 {
	sorted := slices.Clone(v)
	slices.Sort(sorted)
	return (sorted[len(v)/2] + sorted[(len(v)-1)/2]) / 2
}
func (v vector) dot(other vector) float64 {
	sum := 0.0
	for i, value := range v {
		sum += value * other[i]
	}
	return sum
}
func (v vector) unit() vector {
	result := make(vector, len(v))
	norm := max(math.Sqrt(v.dot(v)), 1e-12)
	for i, x := range v {
		result[i] = x / norm
	}
	return result
}
func (v vector) standard() vector {
	mean := v.mean()
	result := make(vector, len(v))
	for i, x := range v {
		result[i] = x - mean
	}
	scale := max(math.Sqrt(result.dot(result)/float64(len(v))), 1e-12)
	for i := range result {
		result[i] /= scale
	}
	return result
}
func (v vector) projected(basis matrix) vector {
	result := slices.Clone(v)
	for _, row := range basis {
		contribution := v.dot(row)
		for i, x := range row {
			result[i] -= contribution * x
		}
	}
	return result
}
func (m matrix) mean() vector {
	result := make(vector, len(m[0]))
	for _, row := range m {
		for i, v := range row {
			result[i] += v
		}
	}
	for i := range result {
		result[i] /= float64(len(m))
	}
	return result
}
func (m matrix) multiply(v vector) vector {
	result := make(vector, len(m))
	for i, row := range m {
		result[i] = v.dot(row)
	}
	return result
}
func blend(left, right vector, l, r float64) vector {
	result := make(vector, len(left))
	for i := range result {
		result[i] = l*left[i] + r*right[i]
	}
	return result
}

func histogram(values []int, size int, index func(int) int) vector {
	bins := make(vector, size)
	for _, value := range values {
		bins[index(value)]++
	}
	total := float64(len(values)) + 0.5*float64(size)
	for i, v := range bins {
		bins[i] = math.Sqrt((v + 0.5) / total)
	}
	return bins
}
func digit(value int) int  { return value % 10 }
func bucket(value int) int { return (value - 1) * 16 / vocabulary }
func frequencyBlocks(values []int) matrix {
	hellinger := histogram(values, vocabulary, func(n int) int { return n - 1 })
	ordered := make(vector, 0, 74)
	start := 0
	for block := range 4 {
		length := len(values) / 4
		if block < len(values)%4 {
			length++
		}
		ordered = append(ordered, histogram(values[start:start+length], 16, bucket)...)
		start += length
	}
	return matrix{hellinger, append(ordered, histogram(values, 10, digit)...)}
}

func kernel(values []int) vector {
	out := make(vector, 34*3)
	size := float64(len(values))
	for i, value := range values {
		t := (float64(i)+0.5)*2/size - 1
		basis := [3]float64{t, 0.5 * (3*t*t - 1), 0.5 * (5*t*t*t - 3*t)}
		for j := range 24 {
			center := 1 + float64(j)*354/23
			d := (float64(value) - center) / 20
			w := math.Exp(-0.5*d*d) / size
			for k, b := range basis {
				out[j*3+k] += w * b
			}
		}
		for k, b := range basis {
			out[(24+value%10)*3+k] += b / size
		}
	}
	return out
}

func transitions(values []int, bins int, index func(int) int) vector {
	joint := make(vector, bins*bins)
	for i := 1; i < len(values); i++ {
		joint[index(values[i-1])*bins+index(values[i])]++
	}
	total := float64(len(values)-1) + 0.5*float64(bins*bins)
	rows, cols := make(vector, bins), make(vector, bins)
	for i, value := range joint {
		joint[i] = (value + 0.5) / total
		rows[i/bins] += joint[i]
		cols[i%bins] += joint[i]
	}
	for i := range joint {
		joint[i] -= rows[i/bins] * cols[i%bins]
	}
	return joint
}

func centered(values []int) (vector, float64) {
	v := make(vector, len(values))
	for i, x := range values {
		v[i] = float64(x)
	}
	mean := v.mean()
	for i := range v {
		v[i] -= mean
	}
	return v, v.dot(v) / float64(len(v))
}
func shape(values []int) (float64, float64) {
	v, variance := centered(values)
	small, steps := 0, len(v)-1
	for i := range steps {
		if math.Abs(v[i+1]-v[i]) <= 20 {
			small++
		}
	}
	correlation := 1.0
	if variance != 0 {
		correlation = v[1:].dot(v[:steps]) / float64(steps) / variance
	}
	return correlation, float64(small) / float64(steps)
}

func sign(n int) int {
	if n > 0 {
		return 1
	}
	if n < 0 {
		return -1
	}
	return 0
}

// The reference model was trained on the exact order of these 220 features.
// A sample has at least 80 elements by the time it reaches this function.
func sequenceFeatures(values []int) vector {
	z, variance := centered(values)
	scale := max(1.0, math.Sqrt(variance))
	for i := range z {
		z[i] /= scale
	}
	out := make(vector, 0, 220)
	for _, lag := range []int{1, 2, 3, 5, 8, 13, 21, 34} {
		count := len(values) - lag
		stats := vector{z[lag:].dot(z[:count]), 0, 0, 0, 0, 0}
		for i := range count {
			diff := float64(values[i+lag] - values[i])
			size := math.Abs(diff)
			stats[1] += size
			if diff > 0 {
				stats[2]++
			}
			if diff == 0 {
				stats[3]++
			}
			if size <= 5 {
				stats[4]++
			}
			if size <= 20 {
				stats[5]++
			}
		}
		for i := range stats {
			stats[i] /= float64(count)
		}
		stats[1] /= vocabulary
		out = append(out, stats...)
	}
	out = append(out, transitions(values, 8, func(n int) int { return (n - 1) * 8 / vocabulary })...)
	out = append(out, transitions(values, 10, digit)...)
	counts := make(vector, 5)
	for i := 1; i < len(values); i++ {
		if i > 1 {
			current, last := values[i]-values[i-1], values[i-1]-values[i-2]
			if sign(current) == sign(last) {
				counts[0]++
			}
			if current == last {
				counts[1]++
			}
		}
		if digit(values[i]) == digit(values[i-1]) {
			counts[2]++
		}
		if math.Abs(z[i]-z[i-1]) > 1 {
			counts[3]++
		}
		if math.Abs(z[i]-z[i-1]) > 2 {
			counts[4]++
		}
	}
	for i, n := range counts {
		total := len(values) - 1
		if i < 2 {
			total--
		}
		out = append(out, n/float64(total))
	}
	for _, width := range []int{4, 8, 16} {
		sum := 0.0
		for start := 0; start <= len(values)-width; start++ {
			var mask uint16
			for _, n := range values[start : start+width] {
				mask |= 1 << bucket(n)
			}
			sum += float64(bits.OnesCount16(mask)) / float64(width)
		}
		out = append(out, sum/float64(len(values)-width+1))
	}
	return out
}
