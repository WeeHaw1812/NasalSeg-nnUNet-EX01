# NasalSeg-nnUNet-EX01

## Experiment

EX01 - Duplicate Leakage-controlled Baseline

## Objective

Evaluate the impact of duplicate-related data leakage
on 3D CT segmentation performance using nnU-Net.

## Experimental Design

- Dataset: NasalSeg
- Cases: 130
- Unique duplicate-aware groups: 107
- Cross-validation: Group-based 5-fold
- Training cases per fold: 104
- Validation cases per fold: 26
- Architecture: nnU-Net 3d_fullres
- Source version: nnU-Net v2.8.1
- Initialization: Training from scratch

## Controlled Variables

The EXP00 architecture, global fingerprint, plans,
preprocessed data and training configuration are retained.

The primary experimental intervention is the
duplicate-aware cross-validation split.

## Methodological Limitation

Global dataset fingerprinting and preprocessing are retained.
EX01 is not claimed to be a fully leakage-free baseline.

## Source Provenance

EXP00 repository commit:
57d6b1217aebc6be35c18a2410a075d91699b181

EXP00 frozen tag:
exp00-baseline-v1

## Safety Policy

- EXP00 must not be modified.
- EX01 uses independent storage and environments.
- Dataset files and model weights must not be committed.
- All migration files require integrity verification.
- Training is prohibited until all preflight checks pass.

## Current Status

Repository initialization in progress.
Migration and training are not authorized.
