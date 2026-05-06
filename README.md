# Router PON(Optical) Info Viewer

A lightweight Flask-based web application for viewing PON(optical) information from ZTE routers. This project started as a hobby/utility tool and is designed to simplify access to router diagnostics.

![ZTE-Router-PON-Info.png](images/ZTE-Router-PON-Info.png)

## Tested Device

* ZTE F670L
* Firmware: V1.1.10P7N4D

## Features

* Automatic login to the router interface
* Fetches and displays PON (optical) information
* Simple and minimal web interface

## Configuration

Router credentials are stored in a `.env` file for security.

Create a `.env` file in the root directory and add:

```
ROUTER_IP=192.168.1.1
USERNAME=your_username
PASSWORD=your_password
```

## Getting Started

### Clone the repository

```
git clone https://github.com/yourusername/router-optical-info-viewer.git
cd router-optical-info-viewer
```

### Install dependencies

```
pip install -r requirements.txt
```

### Run the app

```
python app.py
```

### Open in browser

```
http://127.0.0.1:5000
```

## Notes

* Make sure your device is connected to the router network
* Works best with supported ZTE firmware versions
* This project is not affiliated with ZTE

## Future Improvements

* Additional router diagnostics
* UI enhancements
* Support for more router models

## License

This project is open source and available under the MIT License.
