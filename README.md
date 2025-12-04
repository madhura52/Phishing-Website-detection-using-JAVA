# Phishing URL Detection System

A complete Java-based machine learning system for detecting phishing websites using Weka.

## Features

- **Automatic Feature Extraction**: Extracts 10 key features from URLs including length, special characters, suspicious keywords, domain entropy, etc.
- **Multiple ML Algorithms**: Trains and compares Decision Tree (J48), Random Forest, and Naive Bayes classifiers
- **Model Evaluation**: Provides accuracy, precision, recall, F1-score, and confusion matrix
- **User-Friendly GUI**: Interactive Swing interface to train models and analyze URLs
- **Model Persistence**: Save and load trained models for future use
- **Auto-Detection**: Automatically detects URL and label columns in CSV datasets

## Dataset Requirements

### Expected Dataset Format

The system expects a CSV file with at least two columns:
1. **URL Column**: Contains the full URLs (e.g., `http://example.com/path`)
2. **Label Column**: Contains binary labels:
   - `phishing` / `legitimate`
   - `1` / `0`
   - `malicious` / `benign`

### Column Auto-Detection

The system automatically detects columns by:
- Scanning header names for keywords like "url", "link", "label", "class", "phishing"
- Analyzing first row content for HTTP/HTTPS patterns
- Detecting binary/categorical label values

### Supported Dataset

This project works with the **PhiUSIIL Phishing URL Dataset** from Kaggle:
- 235,795 URLs (134,850 legitimate + 100,945 phishing)
- Download from: https://www.kaggle.com/datasets/kaggleprollc/phishing-url-websites-dataset-phiusiil/data

## Setup Instructions

### Prerequisites

- Java 11 or higher
- Maven 3.6 or higher
- Internet connection (for first-time Maven dependency download)

### Installation Steps

1. **Clone or download this project**

2. **Download the dataset**
   - Go to Kaggle dataset page
   - Download `phishing_urls.csv` or similar CSV file
   - Place it in the project root directory

3. **Build the project**

   **On Windows:**
Phishing Website Detection System

This project is a machine-learning–based Phishing Website Detection System that analyzes URLs and predicts whether they are Legitimate, Suspicious, or Phishing.
It uses a trained ML model along with feature extractors to detect malicious patterns in website URLs.

🚀 Features

Detects phishing URLs using a trained ML model

Extracts important URL-based features such as:

URL length

Presence of @ symbol

Use of IP address instead of domain

Number of subdomains

Missing HTTPS

Suspicious characters

Uses pre-trained model files:

best_phishing_model.model

best_phishing_model_extractor.model

best_phishing_model_structure.model

Simple project structure using Java + Maven

Dataset included: PhishIITL Phishing URL Dataset

📁 Project Structure
.
├── best_phishing_model.model
├── best_phishing_model_extractor.model
├── best_phishing_model_structure.model
├── executioncommand
├── PhIUSIIL_Phishing_URL_Dataset.xlsx
├── dependency-reduced-pom.xml
├── pom.xml
├── README.md
├── bin/
├── lib/
├── src/
└── target/

🛠 Technologies Used

Java

Machine Learning (Serialized Models)

Maven

Dataset: PhIUSIIL Phishing URL Dataset

▶️ How to Run

Clone the repository:

git clone https://github.com/your-username/PhishingDetectionSystem.git


Navigate to the project directory:

cd PhishingDetectionSystem


Build the project using Maven:

mvn clean install


Run the application:

java -jar target/your-jar-file.jar


(If you have a specific execution command, include it here from the executioncommand file.)

📊 Dataset

The project uses the PhIUSIIL Phishing URL Dataset, which contains labeled URLs for training and testing.
File included:

PhIUSIIL_Phishing_URL_Dataset.xlsx

🤖 Machine Learning Model

The trained model files used for prediction:

best_phishing_model.model

best_phishing_model_extractor.model

best_phishing_model_structure.model

These contain:

Model weights

Feature extractor

Model architecture

📌 Future Improvements

Add real-time URL scanning via API

Add JavaFX GUI

Add browser extension integration

Deploy as a web application

📄 License

This project is open-source. You may modify and distribute it with proper attribution.