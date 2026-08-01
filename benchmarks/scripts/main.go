package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jung-kurt/gofpdf"
)

// ==============================
// CONFIG
// ==============================

var outputDir = "./dataset"
var targetSizesMB = []int{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}

// dummy content (fixed)
var baseParagraph = strings.Repeat(
	"Lorem ipsum dolor sit amet, consectetur adipiscing elit. "+
		"Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. ", 20)

// layout control
const linesPerPage = 40
const charsPerLine = 120

// ==============================
// CALIBRATION
// ==============================

// generate small sample to estimate bytes per page
func calibrateBytesPerPage() int {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetCompression(false)
	pdf.SetFont("Arial", "", 10)

	pages := 20

	for i := 0; i < pages; i++ {
		pdf.AddPage()
		y := 10.0

		for l := 0; l < linesPerPage; l++ {
			text := baseParagraph[:charsPerLine]
			pdf.SetXY(10, y)
			pdf.CellFormat(190, 5, text, "", 0, "L", false, 0, "")
			y += 6
		}
	}

	tmp := "calibration.pdf"
	pdf.OutputFileAndClose(tmp)

	info, _ := os.Stat(tmp)
	os.Remove(tmp)

	bytesPerPage := int(info.Size()) / pages

	fmt.Printf("Calibration: ~%d bytes/page\n", bytesPerPage)

	return bytesPerPage
}

// ==============================
// GENERATOR
// ==============================

func generatePDF(targetMB int, bytesPerPage int) error {
	targetBytes := targetMB * 1024 * 1024

	// hitung jumlah halaman berdasarkan kalibrasi
	pages := targetBytes / bytesPerPage

	fmt.Printf("\nGenerating %dMB (~%d pages)\n", targetMB, pages)

	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetCompression(false)
	pdf.SetFont("Arial", "", 10)

	for i := 0; i < pages; i++ {
		pdf.AddPage()

		y := 10.0
		for l := 0; l < linesPerPage; l++ {
			text := baseParagraph[:charsPerLine]
			pdf.SetXY(10, y)
			pdf.CellFormat(190, 5, text, "", 0, "L", false, 0, "")
			y += 6
		}
	}

	filePath := filepath.Join(outputDir, fmt.Sprintf("%dmb.pdf", targetMB))
	err := pdf.OutputFileAndClose(filePath)
	if err != nil {
		return err
	}

	info, _ := os.Stat(filePath)

	fmt.Printf("Saved: %s | Actual: %.2f MB\n",
		filePath,
		float64(info.Size())/1024.0/1024.0,
	)

	return nil
}

// ==============================
// MAIN
// ==============================

func main() {
	os.MkdirAll(outputDir, os.ModePerm)

	// 🔥 STEP 1: calibration
	bytesPerPage := calibrateBytesPerPage()

	// 🔥 STEP 2: generate dataset
	for _, size := range targetSizesMB {
		err := generatePDF(size, bytesPerPage)
		if err != nil {
			fmt.Println("Error:", err)
			return
		}
	}

	fmt.Println("\n✅ Dataset generated (calibrated & consistent)")
}
