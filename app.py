from flask import Flask, request, render_template
import pickle
import pandas as pd
from URLFeatureExtraction import featureExtraction

app = Flask(__name__)

with open("XGBoostClassifier.pickle.dat", "rb") as f:
    model = pickle.load(f)

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    url_input = ""
    error = None

    if request.method == "POST":
        url_input = request.form.get("url", "").strip()

        if not url_input:
            error = "Please enter a URL."
        else:
            try:
                if not url_input.startswith(("http://", "https://")):
                    url_input = "http://" + url_input

                features = featureExtraction(url_input)

                feature_names = ['Have_IP', 'Have_At', 'URL_Length', 'URL_Depth',
                                  'Redirection', 'https_Domain', 'TinyURL', 'Prefix/Suffix',
                                  'DNS_Record', 'Web_Traffic', 'Domain_Age', 'Domain_End',
                                  'iFrame', 'Mouse_Over', 'Right_Click', 'Web_Forwards']

                # DEBUG
                print("\n── Feature Extraction ──")
                for name, val in zip(feature_names, features):
                    print(f"  {name:20s} = {val}")
                print(f"  Total features: {len(features)}")

                df = pd.DataFrame([features], columns=feature_names)
                prediction = model.predict(df)[0]
                print(f"  Prediction: {prediction}\n")

                result = "phishing" if prediction == 1 else "legitimate"

            except Exception as e:
                import traceback
                error = f"Could not analyze this URL: {str(e)}"
                print(traceback.format_exc())

    return render_template("index.html", result=result, url_input=url_input, error=error)


if __name__ == "__main__":
    app.run(debug=True)