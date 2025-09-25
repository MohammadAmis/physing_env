import sys
import os
from flask import Flask, request, jsonify, render_template, url_for
from flask_cors import CORS  # <- Import CORS
from utils.detection import predict_phishing

# Add the project root directory to the Python path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

app = Flask(__name__)

# Enable CORS for all origins (development only)
# You can later restrict this to your extension ID for production
CORS(app, resources={r"/*": {"origins": "*"}})

@app.route('/detect', methods=["POST"])
def detect():
    data = request.get_json()
    url = data.get('url')
    
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    
    try:
        prediction = predict_phishing(url)
        if prediction.get('isPhishing'):
            redirect_url = url_for(
                'phishy_page', 
                url=url,
                message=prediction.get('message', 'No message available.'),
                confidence=prediction.get('confidence', 'N/A')
            )
            return jsonify({
                'redirect': redirect_url,
                'url': url,
                'message': prediction.get('message'),
                'confidence': prediction.get('confidence')
            })
        else:
            return jsonify(prediction)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/phishy')
def phishy_page():
    url = request.args.get('url', 'N/A')
    message = request.args.get('message', 'No message available.')
    confidence = request.args.get('confidence', 'N/A')
    return render_template('phishy.html', url=url, message=message, confidence=confidence)

if __name__ == '__main__':
    # Use 0.0.0.0 to make it accessible on all interfaces if testing on other devices in LAN
    app.run(debug=True, host="127.0.0.1", port=5000)
