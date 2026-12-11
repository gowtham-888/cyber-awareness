# Model and rule bundle attribution

The URL checker includes the JavaScript inference code and weights from DaveyD347's `malicious-url-classifier` and its `malicious-url-detector` demo, licensed Apache-2.0: https://huggingface.co/DaveyD347/malicious-url-classifier

The model uses TF-IDF character patterns, URL tokens, and 31 URL-structure checks. Its author reports a 96.2% score on a template-disjoint synthetic test set, but notes that it was trained on synthetic URLs and has never seen live malicious URLs. Treat results as guidance, not a guarantee. The model runs locally in the browser; it does not open or transmit the submitted URL.
