package output

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// JUnitCase is one run-all result rendered as a JUnit testcase.
type JUnitCase struct {
	Name       string
	Classname  string
	DurationMs int64
	StatusCode int
	Error      string
}

type junitTestSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Time     string       `xml:"time,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Time     string      `xml:"time,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

// WriteJUnitReport writes run-all results as JUnit XML for CI dashboards.
// A case fails when it carries an error or an HTTP status >= 400.
// Callers must scrub secrets from Error before passing cases in.
func WriteJUnitReport(w io.Writer, suiteName string, cases []JUnitCase) error {
	suite := junitSuite{Name: suiteName, Tests: len(cases)}
	var totalMs int64
	for _, c := range cases {
		totalMs += c.DurationMs
		jc := junitCase{
			Name:      c.Name,
			Classname: c.Classname,
			Time:      fmt.Sprintf("%.3f", float64(c.DurationMs)/1000),
		}
		if jc.Classname == "" {
			jc.Classname = suiteName
		}
		switch {
		case c.Error != "":
			suite.Failures++
			jc.Failure = &junitFailure{Message: firstLine(c.Error), Type: "error", Body: c.Error}
		case c.StatusCode >= 400:
			suite.Failures++
			msg := fmt.Sprintf("HTTP %d", c.StatusCode)
			jc.Failure = &junitFailure{Message: msg, Type: "http_status", Body: msg}
		}
		suite.Cases = append(suite.Cases, jc)
	}
	suite.Time = fmt.Sprintf("%.3f", float64(totalMs)/1000)
	report := junitTestSuites{
		Tests:    suite.Tests,
		Failures: suite.Failures,
		Time:     suite.Time,
		Suites:   []junitSuite{suite},
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	return enc.Flush()
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
