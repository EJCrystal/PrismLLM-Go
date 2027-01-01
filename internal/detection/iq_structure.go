package detection

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/andybalholm/cascadia"
	"golang.org/x/net/html"
)

var (
	iqCodeFence       = regexp.MustCompile("(?is)```(?:html|svg|json)?\\s*(.*?)```")
	iqDocument        = regexp.MustCompile(`(?i)<!doctype html|<html\b`)
	iqBody            = regexp.MustCompile(`(?i)<body\b`)
	iqSVG             = regexp.MustCompile(`(?i)<svg\b`)
	iqAnimation       = regexp.MustCompile(`(?i)<animate(?:Transform|Motion)?\b|@keyframes\b|animation\s*:`)
	iqExternal        = regexp.MustCompile(`(?i)(?:src|href|poster)\s*=\s*["']\s*(?:https?:)?//|@import\b|url\(\s*["']?\s*(?:https?:)?//`)
	iqCamelCase       = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	iqBackground      = regexp.MustCompile(`(?i)(^|[ -])(sun|cloud|hill|mountain|road|ground|sky|sea|ocean|island|bush|tree)-?\d*([ -]|$)`)
	iqBackgroundValue = regexp.MustCompile(`(?i)\bbackground(?:-color|-image)?\s*:\s*([^;}]+)`)
	iqStylesheetRule  = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	iqFar             = regexp.MustCompile(`(?:^|-)\b(?:far|back)-.*?\b(?:leg|legs|thigh|foot|feet|ankle|shin|limb)(?:-|$)`)
	iqNear            = regexp.MustCompile(`(?:^|-)\b(?:near|front)-.*?\b(?:leg|legs|thigh|foot|feet|ankle|shin|limb)(?:-|$)`)
	iqBike            = regexp.MustCompile(`bicycle|bike|frame|wheel|crank|chain`)
	iqRider           = regexp.MustCompile(`bird|rider|pelican|torso`)
)

const iqPreviewHeader = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><style>html,body{margin:0;min-height:100%;background:#fff}body{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh}body>svg{display:block;max-width:100%;max-height:100vh;height:auto}body>svg:not([width]){width:100%}</style></head>`

func iqHTML(text string) string {
	for _, fragment := range iqCodeFence.FindAllStringSubmatch(text, -1) {
		if iqDocument.MatchString(fragment[1]) || iqSVG.MatchString(fragment[1]) {
			text = fragment[1]
			break
		}
	}
	// Find offsets in the original string, since Unicode case conversion can
	// change byte length before the first tag.
	for _, part := range []struct {
		start               *regexp.Regexp
		end, header, footer string
	}{
		{iqDocument, "</html>", "", ""},
		{iqBody, "</body>", iqPreviewHeader, "</html>"},
		{iqSVG, "</svg>", iqPreviewHeader + "<body>", "</body></html>"},
	} {
		pos := part.start.FindStringIndex(text)
		if pos == nil {
			continue
		}
		fragment := strings.TrimSpace(text[pos[0]:])
		end := regexp.MustCompile("(?i)"+part.end).FindAllStringIndex(fragment, -1)
		if len(end) > 0 {
			fragment = fragment[:end[len(end)-1][1]]
		}
		return part.header + fragment + part.footer
	}
	return ""
}

func analyzePelican(text string) iqEvaluation {
	result := iqEvaluation{html: iqHTML(text), verdict: "failed"}
	result.check("html", "可解析为 HTML/SVG", result.html != "")
	result.check("svg", "包含内联 SVG", iqSVG.MatchString(result.html))
	result.check("animation", "包含循环动画", iqAnimation.MatchString(result.html))
	result.check("self-contained", "不依赖外部资源", result.html != "" && !iqExternal.MatchString(result.html))
	if result.html == "" {
		return result
	}
	doc, err := html.Parse(strings.NewReader(result.html))
	if err != nil {
		return result
	}
	backgrounds := iqStylesheetBackgrounds(doc)
	roots := 0
	split := false
	var far, near, bike, rider iqLayers
	index := 0
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		index++
		inSVG, hidden := false, false
		for ancestor := node; ancestor != nil; ancestor = ancestor.Parent {
			switch ancestor.Data {
			case "defs", "symbol", "clipPath", "mask", "pattern", "marker":
				hidden = true
			case "svg":
				if ancestor != node {
					inSVG = true
				}
			}
		}
		if node.Data == "svg" && !inSVG {
			roots++
		}
		if hidden {
			continue
		}
		for _, attr := range node.Attr {
			switch attr.Key {
			case "class", "id", "data-layer", "data-part", "data-name":
			default:
				continue
			}
			if attr.Key == "class" && !inSVG && iqBackground.MatchString(attr.Val) && iqPaintsBackground(node, backgrounds) {
				split = true
			}
			for _, word := range strings.Fields(attr.Val) {
				name := strings.ToLower(iqCamelCase.ReplaceAllString(strings.ReplaceAll(word, "_", "-"), "$1-$2"))
				if iqFar.MatchString(name) {
					far.add(node, index)
				}
				if iqNear.MatchString(name) {
					near.add(node, index)
				}
				if iqBike.MatchString(name) {
					bike.add(node, index)
				}
				if iqRider.MatchString(name) {
					rider.add(node, index)
				}
			}
		}
	}
	result.check("single-scene", "场景绘制在同一 SVG 内", roots == 1 && !split)
	if roots != 1 {
		result.checks[4]["detail"] = fmt.Sprintf("检测到 %d 个独立 SVG", roots)
	} else if split {
		result.checks[4]["detail"] = "检测到用 HTML 块拼的背景"
	}
	result.layerCheck("far-layer-order", "远侧腿画在自行车之前", far, bike)
	result.layerCheck("near-layer-order", "近侧腿画在鹈鹕之后", rider, near)
	if roots == 0 {
		return result
	}
	result.verdict = "review"
	for _, check := range result.checks {
		if check["decisive"] == true && check["passed"] == false {
			result.verdict = "incorrect"
			break
		}
	}
	return result
}

// iqStylesheetBackgrounds compiles selectors of rules that paint a background.
// Matching the parsed DOM preserves ancestor, child and sibling restrictions.
func iqStylesheetBackgrounds(doc *html.Node) []cascadia.Matcher {
	var backgrounds []cascadia.Matcher
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode || node.Data != "style" {
			continue
		}
		var sheet strings.Builder
		for child := range node.Descendants() {
			if child.Type == html.TextNode {
				sheet.WriteString(child.Data)
			}
		}
		for _, rule := range iqStylesheetRule.FindAllStringSubmatch(sheet.String(), -1) {
			if !iqBackgroundDeclarations(rule[2]) {
				continue
			}
			if selector, err := cascadia.ParseGroup(strings.TrimSpace(rule[1])); err == nil {
				backgrounds = append(backgrounds, selector)
			}
		}
	}
	return backgrounds
}

// iqBackgroundDeclarations reports whether declarations contain a background
// value that paints content rather than clearing or inheriting a background.
func iqBackgroundDeclarations(declarations string) bool {
	for _, decl := range iqBackgroundValue.FindAllStringSubmatch(declarations, -1) {
		switch strings.ToLower(strings.TrimSpace(decl[1])) {
		case "none", "transparent", "initial", "unset", "inherit":
		default:
			return true
		}
	}
	return false
}

// iqPaintsBackground distinguishes HTML scenery from layout wrappers around SVG.
func iqPaintsBackground(node *html.Node, backgrounds []cascadia.Matcher) bool {
	switch node.Data {
	case "div", "section", "main", "header":
	default:
		return false
	}
	for _, attr := range node.Attr {
		if attr.Key == "style" && iqBackgroundDeclarations(attr.Val) {
			return true
		}
	}
	for _, selector := range backgrounds {
		if selector.Match(node) {
			return true
		}
	}
	hasSVG := false
	for child := range node.Descendants() {
		if child.Type == html.TextNode && child.Parent == node && strings.TrimSpace(child.Data) != "" {
			return true
		}
		if child.Type != html.ElementNode {
			continue
		}
		switch child.Data {
		case "svg":
			hasSVG = true
		case "img", "video", "canvas", "picture":
			return true
		}
	}
	return !hasSVG
}

type iqLayers struct {
	nodes       map[*html.Node]bool
	first, last int
}

func (layers *iqLayers) add(node *html.Node, index int) {
	if layers.nodes == nil {
		layers.nodes = map[*html.Node]bool{}
		layers.first = index
	}
	layers.nodes[node] = true
	layers.last = index
}

func (layers iqLayers) nestedIn(other iqLayers) bool {
	for node := range layers.nodes {
		for parent := node; parent != nil; parent = parent.Parent {
			if other.nodes[parent] {
				return true
			}
		}
	}
	return false
}

func (result *iqEvaluation) layerCheck(id, label string, before, after iqLayers) {
	// Ambiguous or missing labels are advisory; only a provably reversed order fails.
	decisive := before.first > 0 && after.first > 0 && !before.nestedIn(after) && !after.nestedIn(before)
	result.check(id, label, !decisive || before.last < after.first)
	if !decisive {
		check := result.checks[len(result.checks)-1]
		check["decisive"] = false
		check["detail"] = "标记不足或图元嵌套，请结合画面确认绘制顺序"
	}
}
