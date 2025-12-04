package com.phishing.detection;

import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instance;
import weka.core.Instances;
import java.io.Serializable;
import java.net.URL;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Extracts numerical features from URLs for phishing detection
 * FIXED VERSION - Better validation and error handling
 */
public class URLFeatureExtractor implements Serializable {
    private static final long serialVersionUID = 1L;
    
    private static final String[] SUSPICIOUS_KEYWORDS = {
        "login", "verify", "secure", "bank", "update", "account", "signin",
        "password", "confirm", "suspended", "locked", "unusual", "click",
        "urgent", "alert", "warning", "paypal", "ebay", "amazon", "apple"
    };
    
    private static final Pattern IP_PATTERN = Pattern.compile(
        "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"
    );
    
    /**
     * Extract 10 key features from a URL with validation
     */
    public double[] extractFeatures(String urlString) throws Exception {
        // Validate URL is not just a number
        if (urlString == null || urlString.trim().isEmpty()) {
            throw new Exception("URL is empty");
        }
        
        urlString = urlString.trim();
        
        // Check if it's just a number (0 or 1) - INVALID
        if (urlString.equals("0") || urlString.equals("1") || 
            urlString.matches("^\\d+$")) {
            throw new Exception("Invalid URL: Got number '" + urlString + "' instead of URL");
        }
        
        // Add http:// if missing
        if (!urlString.startsWith("http://") && !urlString.startsWith("https://")) {
            urlString = "http://" + urlString;
        }
        
        double[] features = new double[10];
        
        try {
            URL url = new URL(urlString);
            String fullUrl = urlString.toLowerCase();
            String host = url.getHost().toLowerCase();
            String path = url.getPath().toLowerCase();
            String query = url.getQuery();
            
            // Feature 1: URL Length
            features[0] = urlString.length();
            
            // Feature 2: Number of dots
            features[1] = countOccurrences(fullUrl, '.');
            
            // Feature 3: Presence of @ symbol
            features[2] = fullUrl.contains("@") ? 1 : 0;
            
            // Feature 4: Presence of hyphen in domain
            features[3] = host.contains("-") ? 1 : 0;
            
            // Feature 5: Uses HTTPS
            features[4] = url.getProtocol().equals("https") ? 1 : 0;
            
            // Feature 6: Domain contains IP address
            features[5] = IP_PATTERN.matcher(host).find() ? 1 : 0;
            
            // Feature 7: Number of query parameters
            features[6] = countQueryParameters(query);
            
            // Feature 8: Count of suspicious keywords
            features[7] = countSuspiciousKeywords(fullUrl);
            
            // Feature 9: Number of digits in URL
            features[8] = countDigits(fullUrl);
            
            // Feature 10: Domain entropy
            features[9] = calculateEntropy(host);
            
        } catch (Exception e) {
            throw new Exception("Failed to parse URL: " + urlString + " - " + e.getMessage());
        }
        
        return features;
    }
    
    private int countOccurrences(String str, char ch) {
        int count = 0;
        for (char c : str.toCharArray()) {
            if (c == ch) count++;
        }
        return count;
    }
    
    private int countQueryParameters(String query) {
        if (query == null || query.isEmpty()) return 0;
        return query.split("&").length;
    }
    
    private int countSuspiciousKeywords(String url) {
        int count = 0;
        for (String keyword : SUSPICIOUS_KEYWORDS) {
            if (url.contains(keyword)) {
                count++;
            }
        }
        return count;
    }
    
    private int countDigits(String str) {
        int count = 0;
        for (char c : str.toCharArray()) {
            if (Character.isDigit(c)) count++;
        }
        return count;
    }
    
    private double calculateEntropy(String text) {
        if (text == null || text.isEmpty()) return 0.0;
        
        Map<Character, Integer> freqMap = new HashMap<>();
        for (char c : text.toCharArray()) {
            freqMap.put(c, freqMap.getOrDefault(c, 0) + 1);
        }
        
        double entropy = 0.0;
        int length = text.length();
        
        for (int freq : freqMap.values()) {
            double probability = (double) freq / length;
            entropy -= probability * (Math.log(probability) / Math.log(2));
        }
        
        return entropy;
    }
    
    public Instances createDataset(List<double[]> featuresList, List<String> labels) {
        ArrayList<Attribute> attributes = new ArrayList<>();
        attributes.add(new Attribute("url_length"));
        attributes.add(new Attribute("dots_count"));
        attributes.add(new Attribute("has_at_symbol"));
        attributes.add(new Attribute("has_hyphen_domain"));
        attributes.add(new Attribute("uses_https"));
        attributes.add(new Attribute("has_ip_address"));
        attributes.add(new Attribute("query_params_count"));
        attributes.add(new Attribute("suspicious_keywords_count"));
        attributes.add(new Attribute("digits_count"));
        attributes.add(new Attribute("domain_entropy"));
        
        ArrayList<String> classValues = new ArrayList<>();
        classValues.add("legitimate");
        classValues.add("phishing");
        Attribute classAttr = new Attribute("class", classValues);
        attributes.add(classAttr);
        
        Instances dataset = new Instances("PhishingURLDataset", attributes, featuresList.size());
        dataset.setClassIndex(dataset.numAttributes() - 1);
        
        for (int i = 0; i < featuresList.size(); i++) {
            double[] features = featuresList.get(i);
            String label = labels.get(i);
            
            double[] instanceValues = new double[attributes.size()];
            System.arraycopy(features, 0, instanceValues, 0, features.length);
            
            instanceValues[attributes.size() - 1] = classValues.indexOf(label);
            
            Instance instance = new DenseInstance(1.0, instanceValues);
            dataset.add(instance);
        }
        
        return dataset;
    }
    
    public Instance createInstance(double[] features, Instances datasetStructure) {
        double[] instanceValues = new double[datasetStructure.numAttributes()];
        System.arraycopy(features, 0, instanceValues, 0, features.length);
        
        Instance instance = new DenseInstance(1.0, instanceValues);
        instance.setDataset(datasetStructure);
        
        return instance;
    }
}
