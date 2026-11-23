(function() {
  'use strict';

  class SessionLockSDK {
    constructor(options = {}) {
      this.apiUrl = options.apiUrl || 'http://localhost:8000';
      this.sessionId = options.sessionId || null;
      this.tenantId = options.tenantId || null;
      this.userId = options.userId || null;
      this.enabled = options.enabled !== false;
      this.buffer = { keystroke: [], mouse: [], touch: [] };
      this.keyDown = new Map();
      this.pressTimes = [];
      this.lastKeyUpTime = 0;
      this.sendInterval = options.sendInterval || 5000;
      this.maxBufferSize = options.maxBufferSize || 100;
      this.intervalId = null;
      this.isCollecting = false;
    }

    init(sessionId, tenantId, userId) {
      this.sessionId = sessionId;
      this.tenantId = tenantId;
      this.userId = userId;
      if (this.enabled) {
        this.startCollection();
      }
    }

    startCollection() {
      if (this.isCollecting) return;
      this.isCollecting = true;
      this._bindEvents();
      this.intervalId = setInterval(() => this.flush(), this.sendInterval);
      console.log('[SessionLock] Biometrics collection started');
    }

    stopCollection() {
      this.isCollecting = false;
      this._unbindEvents();
      if (this.intervalId) {
        clearInterval(this.intervalId);
        this.intervalId = null;
      }
      this.flush();
      console.log('[SessionLock] Biometrics collection stopped');
    }

    _bindEvents() {
      this._handleKeydown = this._handleKeydown.bind(this);
      this._handleKeyup = this._handleKeyup.bind(this);
      this._handleMousemove = this._handleMousemove.bind(this);
      this._handleTouchStart = this._handleTouchStart.bind(this);
      this._handleClick = this._handleClick.bind(this);
      this._handleScroll = this._handleScroll.bind(this);

      document.addEventListener('keydown', this._handleKeydown, true);
      document.addEventListener('keyup', this._handleKeyup, true);
      document.addEventListener('mousemove', this._handleMousemove, { passive: true });
      document.addEventListener('touchstart', this._handleTouchStart, { passive: true });
      document.addEventListener('click', this._handleClick, { passive: true });
      document.addEventListener('scroll', this._handleScroll, { passive: true });
    }

    _unbindEvents() {
      document.removeEventListener('keydown', this._handleKeydown, true);
      document.removeEventListener('keyup', this._handleKeyup, true);
      document.removeEventListener('mousemove', this._handleMousemove);
      document.removeEventListener('touchstart', this._handleTouchStart);
      document.removeEventListener('click', this._handleClick);
      document.removeEventListener('scroll', this._handleScroll);
    }

    _handleKeydown(e) {
      const now = performance.now();
      if (e.repeat) return;
      this.keyDown.set(e.code, now);
      // Flight time: release of the previous key to press of this key.
      if (this.lastKeyUpTime > 0) {
        const flight = now - this.lastKeyUpTime;
        if (flight > 0 && flight < 1000) {
          this.buffer.keystroke.push({ flight: flight });
        }
      }
      // Digraph latency: press-to-press between consecutive keys.
      const previous = this.pressTimes[this.pressTimes.length - 1];
      if (previous !== undefined) {
        const digraph = now - previous;
        if (digraph > 10 && digraph < 1500) {
          this.buffer.keystroke.push({ digraph: digraph });
        }
      }
      this.pressTimes.push(now);
      if (this.pressTimes.length > 200) {
        this.pressTimes = this.pressTimes.slice(-200);
      }
      this._trimBuffer('keystroke');
    }

    _handleKeyup(e) {
      const now = performance.now();
      const down = this.keyDown.get(e.code);
      if (down === undefined) return;
      this.keyDown.delete(e.code);
      // Dwell time: how long this key was physically held down.
      const dwell = now - down;
      if (dwell > 10 && dwell < 500) {
        this.buffer.keystroke.push({ dwell: dwell });
      }
      this.lastKeyUpTime = now;
      this._trimBuffer('keystroke');
    }

    _handleMousemove(e) {
      this.buffer.mouse.push({
        x: e.clientX,
        y: e.clientY,
        movementX: e.movementX,
        movementY: e.movementY,
        velocity: Math.hypot(e.movementX, e.movementY),
        timestamp: performance.now()
      });
      this._trimBuffer('mouse');
    }

    _handleTouchStart(e) {
      if (e.touches.length > 0) {
        const touch = e.touches[0];
        this.buffer.touch.push({
          x: touch.clientX,
          y: touch.clientY,
          force: touch.force || 0.5,
          radiusX: touch.radiusX || 1,
          radiusY: touch.radiusY || 1,
          timestamp: performance.now()
        });
        this._trimBuffer('touch');
      }
    }

    _handleClick(e) {
      this.buffer.mouse.push({
        x: e.clientX,
        y: e.clientY,
        type: 'click',
        target: e.target.tagName,
        timestamp: performance.now()
      });
      this._trimBuffer('mouse');
    }

    _handleScroll() {
      this.buffer.mouse.push({
        type: 'scroll',
        scrollX: window.scrollX,
        scrollY: window.scrollY,
        timestamp: performance.now()
      });
      this._trimBuffer('mouse');
    }

    _trimBuffer(type) {
      if (this.buffer[type].length > this.maxBufferSize) {
        this.buffer[type] = this.buffer[type].slice(-this.maxBufferSize);
      }
    }

    _extractKeystrokeFeatures() {
      const events = this.buffer.keystroke;
      const dwellTimes = events.map(e => e.dwell).filter(d => d > 10 && d < 500);
      const flightTimes = events.map(e => e.flight).filter(f => f > 0 && f < 1000);
      const digraphTimes = events.map(e => e.digraph).filter(d => d > 10 && d < 1500);
      if (dwellTimes.length + flightTimes.length + digraphTimes.length < 3) return null;
      const mean = values => values.length ? values.reduce((a, b) => a + b, 0) / values.length : 0;

      return {
        dwell_times: dwellTimes.slice(-50),
        flight_times: flightTimes.slice(-50),
        digraph_times: digraphTimes.slice(-50),
        keystroke_count: Math.max(dwellTimes.length, flightTimes.length, digraphTimes.length),
        avg_dwell: mean(dwellTimes),
        avg_flight: mean(flightTimes),
        avg_digraph: mean(digraphTimes)
      };
    }

    _extractMouseFeatures() {
      const events = this.buffer.mouse.filter(e => e.velocity !== undefined);
      if (events.length < 3) return null;

      const velocities = events.map(e => e.velocity).filter(v => v > 0);
      const accelerations = [];
      for (let i = 1; i < events.length; i++) {
        const dt = events[i].timestamp - events[i-1].timestamp;
        if (dt > 0) {
          const accel = (events[i].velocity - events[i-1].velocity) / dt;
          accelerations.push(accel);
        }
      }

      return {
        velocities: velocities.slice(-100),
        accelerations: accelerations.slice(-100),
        movement_count: events.length,
        avg_velocity: velocities.length ? velocities.reduce((a, b) => a + b, 0) / velocities.length : 0,
        max_velocity: velocities.length ? Math.max(...velocities) : 0
      };
    }

    _extractTouchFeatures() {
      const events = this.buffer.touch;
      if (events.length < 2) return null;

      const pressures = events.map(e => e.force).filter(p => p > 0);
      const areas = events.map(e => (e.radiusX || 1) * (e.radiusY || 1) * Math.PI);

      return {
        pressures: pressures.slice(-50),
        areas: areas.slice(-50),
        touch_count: events.length,
        avg_pressure: pressures.length ? pressures.reduce((a, b) => a + b, 0) / pressures.length : 0
      };
    }

    async flush() {
      if (!this.sessionId || !this.enabled) return;

      const keystroke = this._extractKeystrokeFeatures();
      const mouse = this._extractMouseFeatures();
      const touch = this._extractTouchFeatures();

      if (!keystroke && !mouse && !touch) return;

      try {
        const response = await fetch(`${this.apiUrl}/api/v1/biometrics/collect`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({
            session_id: this.sessionId,
            keystroke_features: keystroke,
            mouse_features: mouse,
            touch_features: touch
          })
        });

        if (!response.ok) {
          console.warn('[SessionLock] Biometrics submit failed:', response.status);
        }
      } catch (e) {
        console.warn('[SessionLock] Biometrics submit error:', e.message);
      }

      this.buffer = { keystroke: [], mouse: [], touch: [] };
      this.keyDown.clear();
      this.pressTimes = [];
      this.lastKeyUpTime = 0;
    }

    async assessRisk(action, resource, metadata = {}) {
      if (!this.sessionId) throw new Error('Session ID not set');
      const response = await fetch(`${this.apiUrl}/api/v1/risk/assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          session_id: this.sessionId,
          tenant_id: this.tenantId,
          user_id: this.userId,
          action,
          resource,
          metadata
        })
      });
      return response.json();
    }

    async verifyStepUp(method, code) {
      if (!this.sessionId) throw new Error('Session ID not set');
      const response = await fetch(`${this.apiUrl}/api/v1/risk/step-up/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          session_id: this.sessionId,
          method,
          code
        })
      });
      return response.json();
    }

    setEnabled(enabled) {
      this.enabled = enabled;
      if (enabled) this.startCollection();
      else this.stopCollection();
    }
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = SessionLockSDK;
  } else if (typeof define === 'function' && define.amd) {
    define([], () => SessionLockSDK);
  } else {
    window.SessionLockSDK = SessionLockSDK;
  }
})();