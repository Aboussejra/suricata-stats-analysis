import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime
import re

# Configuration
STATS_OF_INTEREST = [
    'decoder.pkts',
    'flow_bypassed.local_pkts',
    'flow_bypassed.local_capture_pkts',
]

def parse_stats_log(filepath):
    """Parse the stats.log file and extract time-series data."""
    data = []
    current_timestamp = None
    
    with open(filepath, 'r') as f:
        for line in f:
            # Check for date line
            date_match = re.match(r'^Date: (.+?) \(uptime: (.+?)\)', line)
            if date_match:
                date_str = date_match.group(1)
                uptime = date_match.group(2)
                # Parse date: "10/17/2025 -- 07:33:47"
                current_timestamp = datetime.strptime(date_str, '%m/%d/%Y -- %H:%M:%S')
                continue
            
            # Check for stats lines
            if current_timestamp and '|' in line and 'Counter' not in line:
                parts = [p.strip() for p in line.split('|')]
                if len(parts) >= 3:
                    counter_name = parts[0]
                    tm_name = parts[1]
                    value_str = parts[2]
                    
                    # Only process stats we're interested in
                    if counter_name in STATS_OF_INTEREST:
                        try:
                            value = int(value_str)
                            data.append({
                                'timestamp': current_timestamp,
                                'counter': counter_name,
                                'value': value
                            })
                        except ValueError:
                            pass
    
    return pd.DataFrame(data)

def calculate_rates(df):
    """Calculate rates of change (derivatives) for each counter."""
    rates_data = []
    
    for counter in df['counter'].unique():
        counter_df = df[df['counter'] == counter].sort_values('timestamp').reset_index(drop=True)
        
        for i in range(1, len(counter_df)):
            time_diff = (counter_df.loc[i, 'timestamp'] - counter_df.loc[i-1, 'timestamp']).total_seconds()
            value_diff = counter_df.loc[i, 'value'] - counter_df.loc[i-1, 'value']
            
            if time_diff > 0:
                rate = value_diff / time_diff
                rates_data.append({
                    'timestamp': counter_df.loc[i, 'timestamp'],
                    'counter': counter,
                    'rate': rate
                })
    
    return pd.DataFrame(rates_data)

def calculate_bypass_rate(df):
    """Calculate the bypass rate (flow_bypassed.local_pkts / decoder.pkts)."""
    bypass_data = []
    
    # Get unique timestamps
    timestamps = sorted(df['timestamp'].unique())
    
    for timestamp in timestamps:
        ts_data = df[df['timestamp'] == timestamp]
        
        # Get values for both counters
        decoder_pkts = ts_data[ts_data['counter'] == 'decoder.pkts']['value'].values
        bypass_pkts = ts_data[ts_data['counter'] == 'flow_bypassed.local_pkts']['value'].values
        
        if len(decoder_pkts) > 0 and len(bypass_pkts) > 0 and decoder_pkts[0] > 0:
            bypass_rate = bypass_pkts[0] / decoder_pkts[0]
            bypass_data.append({
                'timestamp': timestamp,
                'bypass_rate': bypass_rate,
                'bypass_percentage': bypass_rate * 100
            })
    
    return pd.DataFrame(bypass_data)

def format_large_number(num):
    """Format large numbers in a readable way."""
    if abs(num) >= 1e12:
        return f'{num/1e12:.2f}T'
    elif abs(num) >= 1e9:
        return f'{num/1e9:.2f}B'
    elif abs(num) >= 1e6:
        return f'{num/1e6:.2f}M'
    elif abs(num) >= 1e3:
        return f'{num/1e3:.2f}K'
    else:
        return f'{num:.2f}'

def main():
    st.set_page_config(page_title="Suricata Stats Visualizer", layout="wide")
    
    st.title("📊 Suricata Stats Visualizer")
    st.markdown("Analyzing network statistics from stats.log")
    
    # Load data
    with st.spinner("Loading and parsing stats.log..."):
        df = parse_stats_log('stats.log')
    
    if df.empty:
        st.error("No data found in stats.log")
        return
    
    # Calculate rates and bypass rate
    with st.spinner("Calculating rates and bypass metrics..."):
        rates_df = calculate_rates(df)
        bypass_df = calculate_bypass_rate(df)
    
    # Sidebar for controls
    st.sidebar.header("Controls")
    
    # Counter selection
    available_counters = sorted(df['counter'].unique())
    selected_counters = st.sidebar.multiselect(
        "Select Counters to Display",
        options=available_counters,
        default=available_counters
    )
    
    if not selected_counters:
        st.warning("Please select at least one counter to display")
        return
    
    # Filter data
    filtered_df = df[df['counter'].isin(selected_counters)]
    filtered_rates = rates_df[rates_df['counter'].isin(selected_counters)]
    
    # Display summary statistics
    st.header("📈 Summary Statistics")
    
    cols = st.columns(len(selected_counters))
    for idx, counter in enumerate(selected_counters):
        counter_data = filtered_df[filtered_df['counter'] == counter]
        with cols[idx]:
            st.metric(
                label=counter,
                value=format_large_number(counter_data['value'].iloc[-1]),
                delta=format_large_number(counter_data['value'].iloc[-1] - counter_data['value'].iloc[0])
            )
    
    # Tab layout
    tab1, tab2, tab3 = st.tabs(["📊 Values Over Time", "🚀 Rate of Change", "📉 Bypass Rate (Non-XDP)"])
    
    with tab1:
        st.subheader("Counter Values Over Time")
        
        fig = make_subplots(
            rows=len(selected_counters),
            cols=1,
            subplot_titles=selected_counters,
            vertical_spacing=0.1
        )
        
        for idx, counter in enumerate(selected_counters, 1):
            counter_data = filtered_df[filtered_df['counter'] == counter]
            fig.add_trace(
                go.Scatter(
                    x=counter_data['timestamp'],
                    y=counter_data['value'],
                    mode='lines',
                    name=counter,
                    line=dict(width=2),
                    hovertemplate='<b>Time</b>: %{x}<br><b>Value</b>: %{y:,.0f}<extra></extra>'
                ),
                row=idx,
                col=1
            )
            
            fig.update_xaxes(title_text="Time", row=idx, col=1)
            fig.update_yaxes(title_text="Value", row=idx, col=1)
        
        fig.update_layout(
            height=400 * len(selected_counters),
            showlegend=False,
            hovermode='x unified'
        )
        
        st.plotly_chart(fig, use_container_width=True)
    
    with tab2:
        st.subheader("Rate of Change (per second)")
        st.markdown("*Shows how fast each counter is changing*")
        
        if not filtered_rates.empty:
            fig = make_subplots(
                rows=len(selected_counters),
                cols=1,
                subplot_titles=selected_counters,
                vertical_spacing=0.1
            )
            
            for idx, counter in enumerate(selected_counters, 1):
                counter_data = filtered_rates[filtered_rates['counter'] == counter]
                fig.add_trace(
                    go.Scatter(
                        x=counter_data['timestamp'],
                        y=counter_data['rate'],
                        mode='lines',
                        name=counter,
                        line=dict(width=2),
                        hovertemplate='<b>Time</b>: %{x}<br><b>Rate</b>: %{y:,.2f}/s<extra></extra>'
                    ),
                    row=idx,
                    col=1
                )
                
                fig.update_xaxes(title_text="Time", row=idx, col=1)
                fig.update_yaxes(title_text="Rate (per second)", row=idx, col=1)
            
            fig.update_layout(
                height=400 * len(selected_counters),
                showlegend=False,
                hovermode='x unified'
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # Show average rates
            st.subheader("Average Rates")
            rate_summary = filtered_rates.groupby('counter')['rate'].agg(['mean', 'min', 'max']).reset_index()
            rate_summary.columns = ['Counter', 'Average Rate/sec', 'Min Rate/sec', 'Max Rate/sec']
            st.dataframe(rate_summary, use_container_width=True)
        else:
            st.info("Not enough data points to calculate rates")
    
    with tab3:
        st.subheader("Bypass Rate: flow_bypassed.local_pkts / decoder.pkts")
        st.markdown("*Shows the proportion of packets that are NOT bypassed by XDP (local bypass)*")
        st.markdown("**Higher values = more packets bypassing XDP and being processed locally**")
        
        if not bypass_df.empty:
            # Create main chart
            fig = go.Figure()
            
            fig.add_trace(
                go.Scatter(
                    x=bypass_df['timestamp'],
                    y=bypass_df['bypass_percentage'],
                    mode='lines',
                    name='Bypass Rate',
                    line=dict(width=3, color='#1f77b4'),
                    fill='tozeroy',
                    fillcolor='rgba(31, 119, 180, 0.2)',
                    hovertemplate='<b>Time</b>: %{x}<br><b>Bypass Rate</b>: %{y:.2f}%<extra></extra>'
                )
            )
            
            # Add average line
            avg_rate = bypass_df['bypass_percentage'].mean()
            fig.add_hline(
                y=avg_rate, 
                line_dash="dash", 
                line_color="red", 
                annotation_text=f"Average: {avg_rate:.2f}%",
                annotation_position="right"
            )
            
            fig.update_layout(
                height=500,
                xaxis_title="Time",
                yaxis_title="Bypass Rate (%)",
                hovermode='x unified',
                showlegend=True
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # Show statistics
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Average Bypass Rate", f"{avg_rate:.2f}%")
            with col2:
                st.metric("Min Bypass Rate", f"{bypass_df['bypass_percentage'].min():.2f}%")
            with col3:
                st.metric("Max Bypass Rate", f"{bypass_df['bypass_percentage'].max():.2f}%")
            with col4:
                st.metric("Current Bypass Rate", f"{bypass_df['bypass_percentage'].iloc[-1]:.2f}%")
            
            # Show detailed statistics
            with st.expander("📊 Detailed Statistics"):
                stats_df = pd.DataFrame({
                    'Metric': ['Mean', 'Median', 'Std Dev', 'Min', 'Max', '25th Percentile', '75th Percentile'],
                    'Bypass Rate (%)': [
                        bypass_df['bypass_percentage'].mean(),
                        bypass_df['bypass_percentage'].median(),
                        bypass_df['bypass_percentage'].std(),
                        bypass_df['bypass_percentage'].min(),
                        bypass_df['bypass_percentage'].max(),
                        bypass_df['bypass_percentage'].quantile(0.25),
                        bypass_df['bypass_percentage'].quantile(0.75)
                    ]
                })
                st.dataframe(stats_df, use_container_width=True)
        else:
            st.info("Not enough data points to calculate bypass rate. Ensure both 'decoder.pkts' and 'flow_bypassed.local_pkts' are available.")
    
    # Data export section
    with st.expander("📥 Export Data"):
        st.download_button(
            label="Download Raw Data (CSV)",
            data=filtered_df.to_csv(index=False),
            file_name="suricata_stats_raw.csv",
            mime="text/csv"
        )
        
        if not filtered_rates.empty:
            st.download_button(
                label="Download Rates Data (CSV)",
                data=filtered_rates.to_csv(index=False),
                file_name="suricata_stats_rates.csv",
                mime="text/csv"
            )
        
        if not bypass_df.empty:
            st.download_button(
                label="Download Bypass Rate Data (CSV)",
                data=bypass_df.to_csv(index=False),
                file_name="suricata_stats_bypass_rate.csv",
                mime="text/csv"
            )

if __name__ == "__main__":
    main()
