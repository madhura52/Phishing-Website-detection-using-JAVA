package com.phishing.detection;

import com.opencsv.CSVReader;
import java.io.FileReader;

/**
 * Automatically detects URL and label columns in CSV dataset
 * FIXED VERSION - Better URL detection and validation
 */
public class ColumnDetector {
    private int urlColumnIndex = -1;
    private int labelColumnIndex = -1;
    
    public ColumnDetector(String csvFilePath) throws Exception {
        detectColumns(csvFilePath);
    }
    
    private void detectColumns(String csvFilePath) throws Exception {
        try (CSVReader reader = new CSVReader(new FileReader(csvFilePath))) {
            String[] headers = reader.readNext();
            String[] firstDataRow = reader.readNext();
            String[] secondDataRow = reader.readNext();
            String[] thirdDataRow = reader.readNext();
            
            if (headers == null || firstDataRow == null) {
                throw new Exception("CSV file is empty or invalid");
            }
            
            System.out.println("\n=== CSV STRUCTURE DETECTION ===");
            System.out.println("Headers: " + String.join(" | ", headers));
            System.out.println("First row: " + String.join(" | ", firstDataRow));
            
            // Try to detect URL column by header name first
            for (int i = 0; i < headers.length; i++) {
                String header = headers[i].toLowerCase().trim();
                
                // Check header names for URL column
                if (header.equals("url") || header.equals("link") || 
                    header.equals("website") || header.equals("uri")) {
                    urlColumnIndex = i;
                    System.out.println("✓ Found URL column by header: '" + headers[i] + "' at index " + i);
                }
                
                // Check header names for label column
                if (header.equals("label") || header.equals("class") || 
                    header.equals("phishing") || header.equals("target") ||
                    header.equals("status") || header.equals("result")) {
                    labelColumnIndex = i;
                    System.out.println("✓ Found Label column by header: '" + headers[i] + "' at index " + i);
                }
            }
            
            // If URL column not found by header, check content
            if (urlColumnIndex == -1) {
                System.out.println("Checking content for URL patterns...");
                
                for (int i = 0; i < firstDataRow.length; i++) {
                    String value1 = firstDataRow[i] != null ? firstDataRow[i].toLowerCase() : "";
                    String value2 = secondDataRow != null && i < secondDataRow.length ? 
                                   secondDataRow[i].toLowerCase() : "";
                    String value3 = thirdDataRow != null && i < thirdDataRow.length ? 
                                   thirdDataRow[i].toLowerCase() : "";
                    
                    // Check if column contains actual URLs
                    boolean hasUrl1 = value1.startsWith("http://") || value1.startsWith("https://") || 
                                     value1.startsWith("www.");
                    boolean hasUrl2 = value2.startsWith("http://") || value2.startsWith("https://") || 
                                     value2.startsWith("www.");
                    boolean hasUrl3 = value3.startsWith("http://") || value3.startsWith("https://") || 
                                     value3.startsWith("www.");
                    
                    // Must have URLs in multiple rows to be valid
                    if ((hasUrl1 || hasUrl2 || hasUrl3) && 
                        !value1.equals("0") && !value1.equals("1")) {
                        urlColumnIndex = i;
                        System.out.println("✓ Found URL column by content at index " + i);
                        System.out.println("  Sample: " + firstDataRow[i]);
                        break;
                    }
                }
            }
            
            // If label column not found by header, check content
            if (labelColumnIndex == -1) {
                System.out.println("Checking content for label patterns...");
                
                for (int i = 0; i < firstDataRow.length; i++) {
                    if (i == urlColumnIndex) continue; // Skip URL column
                    
                    String value = firstDataRow[i] != null ? firstDataRow[i].toLowerCase().trim() : "";
                    
                    // Check for binary or categorical labels
                    if (value.equals("0") || value.equals("1") || 
                        value.equals("phishing") || value.equals("legitimate") ||
                        value.equals("benign") || value.equals("malicious") ||
                        value.equals("good") || value.equals("bad")) {
                        labelColumnIndex = i;
                        System.out.println("✓ Found Label column by content at index " + i);
                        System.out.println("  Sample value: " + firstDataRow[i]);
                        break;
                    }
                }
            }
            
            System.out.println("\n=== DETECTION RESULTS ===");
            if (urlColumnIndex == -1) {
                System.out.println("✗ URL column: NOT FOUND");
                System.out.println("\n❌ ERROR: Could not find URL column!");
                System.out.println("Expected: Column with values like 'http://example.com'");
                System.out.println("Found in first row: " + String.join(" | ", firstDataRow));
            } else {
                System.out.println("✓ URL column: Index " + urlColumnIndex);
            }
            
            if (labelColumnIndex == -1) {
                System.out.println("✗ Label column: NOT FOUND");
                System.out.println("\n❌ ERROR: Could not find Label column!");
                System.out.println("Expected: Column with values like 0/1 or phishing/legitimate");
            } else {
                System.out.println("✓ Label column: Index " + labelColumnIndex);
            }
            System.out.println("========================\n");
        }
    }
    
    public int getUrlColumnIndex() {
        return urlColumnIndex;
    }
    
    public int getLabelColumnIndex() {
        return labelColumnIndex;
    }
}
