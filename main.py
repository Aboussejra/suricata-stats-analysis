import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime
import re
import sys
import os

# Configuration
STATS_OF_INTEREST = [
    'decoder.pkts',
    'flow_bypassed.local_pkts',
    'flow_bypassed.local_capture_pkts',
    'flow.end.state.capture_bypassed',
    'flow.end.state.local_bypassed',
    'flow_bypassed.closed'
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

def calculate_15min_changes(df):
    """Calculate changes in counters over 15-minute periods."""
    changes_data = []
    
    # Get unique counters
    for counter in df['counter'].unique():
        counter_df = df[df['counter'] == counter].sort_values('timestamp').reset_index(drop=True)
        
        # Process in 15-minute windows
        for i in range(len(counter_df)):
            current_time = counter_df.loc[i, 'timestamp']
            current_value = counter_df.loc[i, 'value']
            
            # Find the data point approximately 15 minutes ago
            time_15min_ago = current_time - pd.Timedelta(minutes=15)
            
            # Find closest timestamp to 15 minutes ago
            time_diffs = abs(counter_df['timestamp'] - time_15min_ago)
            closest_idx = time_diffs.idxmin()
            
            # Only calculate if we have data at least 10 minutes ago (some tolerance)
            if (current_time - counter_df.loc[closest_idx, 'timestamp']).total_seconds() >= 600:
                prev_value = counter_df.loc[closest_idx, 'value']
                change = current_value - prev_value
                time_diff_seconds = (current_time - counter_df.loc[closest_idx, 'timestamp']).total_seconds()
                
                changes_data.append({
                    'timestamp': current_time,
                    'counter': counter,
                    'change': change,
                    'time_window_minutes': time_diff_seconds / 60
                })
    
    return pd.DataFrame(changes_data)

def calculate_15min_bypass_rate(changes_df):
    """Calculate XDP bypass rate for newly added packets in 15-minute windows."""
    bypass_rate_data = []
    
    # Get unique timestamps
    timestamps = sorted(changes_df['timestamp'].unique())
    
    for timestamp in timestamps:
        ts_data = changes_df[changes_df['timestamp'] == timestamp]
        
        # Get changes for both counters
        decoder_change = ts_data[ts_data['counter'] == 'decoder.pkts']['change'].values
        bypass_change = ts_data[ts_data['counter'] == 'flow_bypassed.local_capture_pkts']['change'].values
        
        if len(decoder_change) > 0 and len(bypass_change) > 0 and decoder_change[0] > 0:
            bypass_rate = bypass_change[0] / decoder_change[0]
            bypass_rate_data.append({
                'timestamp': timestamp,
                'decoder_pkts_added': decoder_change[0],
                'local_capture_pkts_added': bypass_change[0],
                'bypass_rate': bypass_rate,
                'bypass_percentage': bypass_rate * 100
            })
    
    return pd.DataFrame(bypass_rate_data)

def calculate_15min_local_bypass_rate(changes_df):
    """Calculate local bypass rate for newly added packets in 15-minute windows."""
    bypass_rate_data = []
    
    # Get unique timestamps
    timestamps = sorted(changes_df['timestamp'].unique())
    
    for timestamp in timestamps:
        ts_data = changes_df[changes_df['timestamp'] == timestamp]
        
        # Get changes for both counters
        decoder_change = ts_data[ts_data['counter'] == 'decoder.pkts']['change'].values
        local_pkts_change = ts_data[ts_data['counter'] == 'flow_bypassed.local_pkts']['change'].values
        
        if len(decoder_change) > 0 and len(local_pkts_change) > 0 and decoder_change[0] > 0:
            bypass_rate = local_pkts_change[0] / decoder_change[0]
            bypass_rate_data.append({
                'timestamp': timestamp,
                'decoder_pkts_added': decoder_change[0],
                'local_pkts_added': local_pkts_change[0],
                'bypass_rate': bypass_rate,
                'bypass_percentage': bypass_rate * 100
            })
    
    return pd.DataFrame(bypass_rate_data)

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
    
    # Get file path from command line argument or use default
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
    else:
        log_file = 'stats.log'
    
    # Check if file exists
    if not os.path.exists(log_file):
        st.error(f"❌ File not found: {log_file}")
        st.info("Usage: streamlit run main.py [path/to/stats.log]")
        st.stop()
    
    st.title("📊 Suricata Stats Visualizer")
    st.markdown(f"Analyzing network statistics from: `{log_file}`")
    
    # Load data
    with st.spinner(f"Loading and parsing {log_file}..."):
        df = parse_stats_log(log_file)
    
    if df.empty:
        st.error("No data found in stats.log")
        return
    
    # Calculate 15-minute changes and bypass rate
    with st.spinner("Calculating 15-minute window changes and bypass metrics..."):
        changes_15min_df = calculate_15min_changes(df)
        bypass_df = calculate_bypass_rate(df)
        bypass_15min_df = calculate_15min_bypass_rate(changes_15min_df)
        local_bypass_15min_df = calculate_15min_local_bypass_rate(changes_15min_df)
    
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
    filtered_changes_15min = changes_15min_df[changes_15min_df['counter'].isin(selected_counters)]
    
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
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "📊 Values Over Time", 
        "📈 15-Minute Changes", 
        "📉 Overall Bypass Rate (Local)",
        "🎯 15-Min XDP Bypass Rate",
        "📊 15-Min Local Bypass Rate Change"
    ])
    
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
        st.subheader("Newly Added Packets in 15-Minute Windows")
        st.markdown("*Shows the change in packet counts over rolling 15-minute periods*")
        
        if not filtered_changes_15min.empty:
            fig = make_subplots(
                rows=len(selected_counters),
                cols=1,
                subplot_titles=selected_counters,
                vertical_spacing=0.1
            )
            
            for idx, counter in enumerate(selected_counters, 1):
                counter_data = filtered_changes_15min[filtered_changes_15min['counter'] == counter]
                fig.add_trace(
                    go.Scatter(
                        x=counter_data['timestamp'],
                        y=counter_data['change'],
                        mode='lines+markers',
                        name=counter,
                        line=dict(width=2),
                        marker=dict(size=4),
                        hovertemplate='<b>Time</b>: %{x}<br><b>Change</b>: %{y:,.0f}<br><extra></extra>'
                    ),
                    row=idx,
                    col=1
                )
                
                fig.update_xaxes(title_text="Time", row=idx, col=1)
                fig.update_yaxes(title_text="Packets Added", row=idx, col=1)
            
            fig.update_layout(
                height=400 * len(selected_counters),
                showlegend=False,
                hovermode='x unified'
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # Show summary statistics
            st.subheader("15-Minute Change Statistics")
            change_summary = filtered_changes_15min.groupby('counter')['change'].agg(['mean', 'min', 'max']).reset_index()
            change_summary.columns = ['Counter', 'Average Change', 'Min Change', 'Max Change']
            change_summary['Average Change'] = change_summary['Average Change'].apply(lambda x: f"{x:,.0f}")
            change_summary['Min Change'] = change_summary['Min Change'].apply(lambda x: f"{x:,.0f}")
            change_summary['Max Change'] = change_summary['Max Change'].apply(lambda x: f"{x:,.0f}")
            st.dataframe(change_summary, use_container_width=True)
        else:
            st.info("Not enough data points to calculate 15-minute changes (need at least 15 minutes of data)")
    
    with tab3:
        st.subheader("Overall Bypass Rate: flow_bypassed.local_pkts / decoder.pkts")
        st.markdown("*Shows the cumulative proportion of packets that are NOT bypassed by XDP (local bypass)*")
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
    
    with tab4:
        st.subheader("15-Minute Bypass Rate: New local_capture_pkts / New decoder.pkts")
        st.markdown("*Shows the bypass rate for **newly added** packets in each 15-minute window*")
        st.markdown("**This shows what percentage of new packets in the last 15 minutes went through local capture bypass**")
        
        if not bypass_15min_df.empty:
            # Create main chart
            fig = go.Figure()
            
            fig.add_trace(
                go.Scatter(
                    x=bypass_15min_df['timestamp'],
                    y=bypass_15min_df['bypass_percentage'],
                    mode='lines+markers',
                    name='15-Min Bypass Rate',
                    line=dict(width=3, color='#2ca02c'),
                    marker=dict(size=6),
                    fill='tozeroy',
                    fillcolor='rgba(44, 160, 44, 0.2)',
                    hovertemplate='<b>Time</b>: %{x}<br><b>Bypass Rate</b>: %{y:.2f}%<extra></extra>'
                )
            )
            
            # Add average line
            avg_rate = bypass_15min_df['bypass_percentage'].mean()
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
                yaxis_title="15-Min Bypass Rate (%)",
                hovermode='x unified',
                showlegend=True
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # Show statistics
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Average 15-Min Rate", f"{avg_rate:.2f}%")
            with col2:
                st.metric("Min 15-Min Rate", f"{bypass_15min_df['bypass_percentage'].min():.2f}%")
            with col3:
                st.metric("Max 15-Min Rate", f"{bypass_15min_df['bypass_percentage'].max():.2f}%")
            with col4:
                st.metric("Current 15-Min Rate", f"{bypass_15min_df['bypass_percentage'].iloc[-1]:.2f}%")
            
            # Show detailed statistics
            with st.expander("📊 Detailed 15-Minute Window Statistics"):
                stats_df = pd.DataFrame({
                    'Metric': ['Mean', 'Median', 'Std Dev', 'Min', 'Max', '25th Percentile', '75th Percentile'],
                    '15-Min Bypass Rate (%)': [
                        bypass_15min_df['bypass_percentage'].mean(),
                        bypass_15min_df['bypass_percentage'].median(),
                        bypass_15min_df['bypass_percentage'].std(),
                        bypass_15min_df['bypass_percentage'].min(),
                        bypass_15min_df['bypass_percentage'].max(),
                        bypass_15min_df['bypass_percentage'].quantile(0.25),
                        bypass_15min_df['bypass_percentage'].quantile(0.75)
                    ]
                })
                st.dataframe(stats_df, use_container_width=True)
                
                # Show recent data points
                st.subheader("Recent 15-Minute Windows")
                recent_df = bypass_15min_df.tail(10).copy()
                recent_df['timestamp'] = recent_df['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
                recent_df['decoder_pkts_added'] = recent_df['decoder_pkts_added'].apply(lambda x: f"{x:,.0f}")
                recent_df['local_capture_pkts_added'] = recent_df['local_capture_pkts_added'].apply(lambda x: f"{x:,.0f}")
                recent_df['bypass_percentage'] = recent_df['bypass_percentage'].apply(lambda x: f"{x:.2f}%")
                recent_df = recent_df[['timestamp', 'decoder_pkts_added', 'local_capture_pkts_added', 'bypass_percentage']]
                recent_df.columns = ['Time', 'New Decoder Packets', 'New Local Capture Packets', 'Bypass Rate']
                st.dataframe(recent_df, use_container_width=True)
        else:
            st.info("Not enough data points to calculate 15-minute bypass rate (need at least 15 minutes of data)")
    
    with tab5:
        st.subheader("15-Minute Local Bypass Rate: New local_pkts / New decoder.pkts")
        st.markdown("*Shows the local bypass rate for **newly added** packets in each 15-minute window*")
        st.markdown("**This shows what percentage of new packets in the last 15 minutes were NOT bypassed by XDP (went through local processing)**")
        
        if not local_bypass_15min_df.empty:
            # Create main chart
            fig = go.Figure()
            
            fig.add_trace(
                go.Scatter(
                    x=local_bypass_15min_df['timestamp'],
                    y=local_bypass_15min_df['bypass_percentage'],
                    mode='lines+markers',
                    name='15-Min Local Bypass Rate',
                    line=dict(width=3, color='#d62728'),
                    marker=dict(size=6),
                    fill='tozeroy',
                    fillcolor='rgba(214, 39, 40, 0.2)',
                    hovertemplate='<b>Time</b>: %{x}<br><b>Local Bypass Rate</b>: %{y:.2f}%<extra></extra>'
                )
            )
            
            # Add average line
            avg_rate = local_bypass_15min_df['bypass_percentage'].mean()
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
                yaxis_title="15-Min Local Bypass Rate (%)",
                hovermode='x unified',
                showlegend=True
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # Show statistics
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Average 15-Min Rate", f"{avg_rate:.2f}%")
            with col2:
                st.metric("Min 15-Min Rate", f"{local_bypass_15min_df['bypass_percentage'].min():.2f}%")
            with col3:
                st.metric("Max 15-Min Rate", f"{local_bypass_15min_df['bypass_percentage'].max():.2f}%")
            with col4:
                st.metric("Current 15-Min Rate", f"{local_bypass_15min_df['bypass_percentage'].iloc[-1]:.2f}%")
            
            # Show detailed statistics
            with st.expander("📊 Detailed 15-Minute Window Statistics"):
                stats_df = pd.DataFrame({
                    'Metric': ['Mean', 'Median', 'Std Dev', 'Min', 'Max', '25th Percentile', '75th Percentile'],
                    '15-Min Local Bypass Rate (%)': [
                        local_bypass_15min_df['bypass_percentage'].mean(),
                        local_bypass_15min_df['bypass_percentage'].median(),
                        local_bypass_15min_df['bypass_percentage'].std(),
                        local_bypass_15min_df['bypass_percentage'].min(),
                        local_bypass_15min_df['bypass_percentage'].max(),
                        local_bypass_15min_df['bypass_percentage'].quantile(0.25),
                        local_bypass_15min_df['bypass_percentage'].quantile(0.75)
                    ]
                })
                st.dataframe(stats_df, use_container_width=True)
                
                # Show recent data points
                st.subheader("Recent 15-Minute Windows")
                recent_df = local_bypass_15min_df.tail(10).copy()
                recent_df['timestamp'] = recent_df['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
                recent_df['decoder_pkts_added'] = recent_df['decoder_pkts_added'].apply(lambda x: f"{x:,.0f}")
                recent_df['local_pkts_added'] = recent_df['local_pkts_added'].apply(lambda x: f"{x:,.0f}")
                recent_df['bypass_percentage'] = recent_df['bypass_percentage'].apply(lambda x: f"{x:.2f}%")
                recent_df = recent_df[['timestamp', 'decoder_pkts_added', 'local_pkts_added', 'bypass_percentage']]
                recent_df.columns = ['Time', 'New Decoder Packets', 'New Local Packets', 'Local Bypass Rate']
                st.dataframe(recent_df, use_container_width=True)
        else:
            st.info("Not enough data points to calculate 15-minute local bypass rate (need at least 15 minutes of data)")
    
    # Data export section
    with st.expander("📥 Export Data"):
        st.download_button(
            label="Download Raw Data (CSV)",
            data=filtered_df.to_csv(index=False),
            file_name="suricata_stats_raw.csv",
            mime="text/csv"
        )
        
        if not changes_15min_df.empty:
            st.download_button(
                label="Download 15-Minute Changes (CSV)",
                data=changes_15min_df.to_csv(index=False),
                file_name="suricata_stats_15min_changes.csv",
                mime="text/csv"
            )
        
        if not bypass_df.empty:
            st.download_button(
                label="Download Bypass Rate Data (CSV)",
                data=bypass_df.to_csv(index=False),
                file_name="suricata_stats_bypass_rate.csv",
                mime="text/csv"
            )
        
        if not bypass_15min_df.empty:
            st.download_button(
                label="Download 15-Min XDP Bypass Rate Data (CSV)",
                data=bypass_15min_df.to_csv(index=False),
                file_name="suricata_stats_15min_xdp_bypass_rate.csv",
                mime="text/csv"
            )
        
        if not local_bypass_15min_df.empty:
            st.download_button(
                label="Download 15-Min Local Bypass Rate Data (CSV)",
                data=local_bypass_15min_df.to_csv(index=False),
                file_name="suricata_stats_15min_local_bypass_rate.csv",
                mime="text/csv"
            )

if __name__ == "__main__":
    main()
