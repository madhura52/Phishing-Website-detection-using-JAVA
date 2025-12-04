package com.phishing.detection;

import weka.classifiers.Classifier;
import weka.classifiers.Evaluation;
import weka.classifiers.trees.J48;
import weka.classifiers.trees.RandomForest;
import weka.classifiers.bayes.NaiveBayes;
import weka.core.Instances;
import com.opencsv.CSVReader;
import java.io.*;
import java.util.*;

public class ModelTrainer {
    private Classifier bestModel;
    private URLFeatureExtractor featureExtractor;
    private Instances datasetStructure;
    private String bestModelName;
    
    public ModelTrainer() {
        this.featureExtractor = new URLFeatureExtractor();
    }
    
    public ModelEvaluation trainAndEvaluateModels(String csvFilePath) throws Exception {
        System.out.println("========================================");
        System.out.println("PHISHING DETECTION TRAINING STARTED");
        System.out.println("========================================");
        System.out.println("Loading dataset from: " + csvFilePath);
        
        Instances dataset = loadAndPrepareDataset(csvFilePath);
        
        if (dataset == null || dataset.numInstances() == 0) {
            throw new Exception("Failed to load dataset or dataset is empty");
        }
        
        System.out.println("\n✓ Dataset loaded successfully!");
        System.out.println("  Total instances: " + dataset.numInstances());
        System.out.println("  Number of features: " + (dataset.numAttributes() - 1));
        System.out.println("  Class attribute: " + dataset.classAttribute().name());
        
        datasetStructure = new Instances(dataset, 0);
        System.out.println("✓ Dataset structure stored");
        
        Map<String, ModelEvaluation> results = new HashMap<>();
        
        System.out.println("\n========================================");
        System.out.println("TRAINING MODELS");
        System.out.println("========================================");
        
        System.out.println("\n[1/3] Training Decision Tree (J48)...");
        J48 j48 = new J48();
        j48.setUnpruned(false);
        results.put("J48", trainAndEvaluate(j48, dataset, "J48"));
        
        System.out.println("\n[2/3] Training Random Forest...");
        RandomForest rf = new RandomForest();
        rf.setNumIterations(100);
        rf.setNumFeatures(0);
        results.put("RandomForest", trainAndEvaluate(rf, dataset, "RandomForest"));
        
        System.out.println("\n[3/3] Training Naive Bayes...");
        NaiveBayes nb = new NaiveBayes();
        results.put("NaiveBayes", trainAndEvaluate(nb, dataset, "NaiveBayes"));
        
        System.out.println("\n========================================");
        System.out.println("MODEL COMPARISON RESULTS");
        System.out.println("========================================");
        
        ModelEvaluation bestEval = null;
        double bestAccuracy = 0;
        
        for (Map.Entry<String, ModelEvaluation> entry : results.entrySet()) {
            String modelName = entry.getKey();
            ModelEvaluation eval = entry.getValue();
            
            System.out.println("\n" + modelName + ":");
            System.out.println("  Accuracy:  " + String.format("%.2f%%", eval.getAccuracy() * 100));
            System.out.println("  Precision: " + String.format("%.2f%%", eval.getPrecision() * 100));
            System.out.println("  Recall:    " + String.format("%.2f%%", eval.getRecall() * 100));
            System.out.println("  F1-Score:  " + String.format("%.2f%%", eval.getF1Score() * 100));
            
            if (eval.getAccuracy() > bestAccuracy) {
                bestAccuracy = eval.getAccuracy();
                bestEval = eval;
                bestModel = eval.getModel();
                bestModelName = modelName;
            }
        }
        
        System.out.println("\n========================================");
        System.out.println("✓ BEST MODEL: " + bestModelName);
        System.out.println("  Final Accuracy: " + String.format("%.2f%%", bestAccuracy * 100));
        System.out.println("========================================");
        
        System.out.println("\nSaving model files...");
        saveModel(bestModel, "best_phishing_model.model");
        System.out.println("✓ All model files saved successfully!");
        
        bestEval.setBestModelName(bestModelName);
        
        System.out.println("\n=== COMPONENT CHECK ===");
        System.out.println("Best Model: " + (bestModel != null ? "✓ SET" : "✗ NULL"));
        System.out.println("Feature Extractor: " + (featureExtractor != null ? "✓ SET" : "✗ NULL"));
        System.out.println("Dataset Structure: " + (datasetStructure != null ? "✓ SET" : "✗ NULL"));
        System.out.println("=======================\n");
        
        return bestEval;
    }
    
    private Instances loadAndPrepareDataset(String csvFilePath) throws Exception {
        System.out.println("\nDetecting CSV columns...");
        
        ColumnDetector detector = new ColumnDetector(csvFilePath);
        int urlColumnIndex = detector.getUrlColumnIndex();
        int labelColumnIndex = detector.getLabelColumnIndex();
        
        if (urlColumnIndex == -1 || labelColumnIndex == -1) {
            throw new Exception("Could not auto-detect URL or label columns.\n" +
                "Expected: A column with URLs (http/https) and a label column (0/1, phishing/legitimate)");
        }
        
        System.out.println("✓ URL column detected at index: " + urlColumnIndex);
        System.out.println("✓ Label column detected at index: " + labelColumnIndex);
        
        List<double[]> featuresList = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        
        System.out.println("\nExtracting features from URLs...");
        
        try (CSVReader reader = new CSVReader(new FileReader(csvFilePath))) {
            String[] headers = reader.readNext();
            
            if (headers != null && headers.length > 0) {
                System.out.println("CSV Headers: " + Arrays.toString(headers));
            }
            
            String[] line;
            int count = 0;
            int skipped = 0;
            int maxRows = 50000;
            
            System.out.println("Processing URLs (max " + maxRows + " rows)...\n");
            
            while ((line = reader.readNext()) != null && count < maxRows) {
                if (line.length > Math.max(urlColumnIndex, labelColumnIndex)) {
                    String url = line[urlColumnIndex];
                    String label = line[labelColumnIndex];
                    
                    if (url != null && !url.isEmpty() && label != null && !label.isEmpty()) {
                        try {
                            double[] features = featureExtractor.extractFeatures(url);
                            featuresList.add(features);
                            
                            String normalizedLabel = normalizeLabel(label);
                            labels.add(normalizedLabel);
                            
                            count++;
                            
                            if (count % 5000 == 0) {
                                System.out.println("  Processed " + count + " URLs...");
                            }
                        } catch (Exception e) {
                            skipped++;
                        }
                    }
                }
            }
            
            System.out.println("\n✓ Feature extraction complete!");
            System.out.println("  Successfully processed: " + count + " URLs");
            if (skipped > 0) {
                System.out.println("  Skipped (invalid): " + skipped + " URLs");
            }
        }
        
        if (featuresList.isEmpty()) {
            throw new Exception("No valid URLs found in dataset. Check file format.");
        }
        
        System.out.println("\nConverting to Weka dataset format...");
        Instances dataset = featureExtractor.createDataset(featuresList, labels);
        System.out.println("✓ Dataset ready for training");
        
        return dataset;
    }
    
    /**
     * FIXED: PhiUSIIL dataset uses 0=phishing, 1=legitimate (inverted!)
     */
    private String normalizeLabel(String label) {
        label = label.toLowerCase().trim();
        
        // PhiUSIIL uses: 0 = phishing, 1 = legitimate
        if (label.equals("0") || label.equals("phishing") || 
            label.equals("malicious") || label.equals("bad")) {
            return "phishing";
        } else if (label.equals("1") || label.equals("legitimate") || 
                   label.equals("benign") || label.equals("safe") || label.equals("good")) {
            return "legitimate";
        }
        
        return label;
    }
    
    private ModelEvaluation trainAndEvaluate(Classifier classifier, Instances data, String modelName) throws Exception {
        if (data.classIndex() == -1) {
            data.setClassIndex(data.numAttributes() - 1);
        }
        
        System.out.println("  Building classifier...");
        classifier.buildClassifier(data);
        
        System.out.println("  ✓ Training complete");
        System.out.println("  Evaluating with 10-fold cross-validation...");
        
        Evaluation eval = new Evaluation(data);
        eval.crossValidateModel(classifier, data, 10, new Random(1));
        
        double accuracy = eval.pctCorrect() / 100.0;
        double precision = eval.weightedPrecision();
        double recall = eval.weightedRecall();
        double f1 = eval.weightedFMeasure();
        
        System.out.println("  ✓ Evaluation complete");
        
        System.out.println("\n  Confusion Matrix:");
        double[][] confusionMatrix = eval.confusionMatrix();
        for (int i = 0; i < confusionMatrix.length; i++) {
            System.out.print("  ");
            for (int j = 0; j < confusionMatrix[i].length; j++) {
                System.out.printf("%8.0f ", confusionMatrix[i][j]);
            }
            System.out.println();
        }
        
        return new ModelEvaluation(classifier, accuracy, precision, recall, f1, modelName);
    }
    
    private void saveModel(Classifier model, String filename) throws Exception {
        weka.core.SerializationHelper.write(filename, model);
        System.out.println("  ✓ Saved: " + filename);
        
        String extractorFile = filename.replace(".model", "_extractor.model");
        weka.core.SerializationHelper.write(extractorFile, featureExtractor);
        System.out.println("  ✓ Saved: " + extractorFile);
        
        String structureFile = filename.replace(".model", "_structure.model");
        weka.core.SerializationHelper.write(structureFile, datasetStructure);
        System.out.println("  ✓ Saved: " + structureFile);
    }
    
    public Classifier getBestModel() {
        return bestModel;
    }
    
    public URLFeatureExtractor getFeatureExtractor() {
        return featureExtractor;
    }
    
    public Instances getDatasetStructure() {
        return datasetStructure;
    }
    
    public String getBestModelName() {
        return bestModelName;
    }
}
