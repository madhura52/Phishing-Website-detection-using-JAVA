package com.phishing.detection;

import weka.classifiers.Classifier;
import java.io.Serializable;

/**
 * Stores evaluation metrics for a trained model
 */
public class ModelEvaluation implements Serializable {
    private static final long serialVersionUID = 1L;
    
    private Classifier model;
    private double accuracy;
    private double precision;
    private double recall;
    private double f1Score;
    private String modelName;
    private String bestModelName;
    
    public ModelEvaluation(Classifier model, double accuracy, double precision, 
                          double recall, double f1Score, String modelName) {
        this.model = model;
        this.accuracy = accuracy;
        this.precision = precision;
        this.recall = recall;
        this.f1Score = f1Score;
        this.modelName = modelName;
    }
    
    public Classifier getModel() {
        return model;
    }
    
    public double getAccuracy() {
        return accuracy;
    }
    
    public double getPrecision() {
        return precision;
    }
    
    public double getRecall() {
        return recall;
    }
    
    public double getF1Score() {
        return f1Score;
    }
    
    public String getModelName() {
        return modelName;
    }
    
    public String getBestModelName() {
        return bestModelName;
    }
    
    public void setBestModelName(String bestModelName) {
        this.bestModelName = bestModelName;
    }
}
